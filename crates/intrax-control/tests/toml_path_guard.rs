//! 跨平台防回归守卫：禁止把 `Path::display()`/`to_string_lossy()` 等路径转换直接
//! 插入包含 TOML 路径键的 `format!` 基本字符串（Windows 反斜杠会被当转义序列）。
//!
//! 正确写法：`intrax_control::config_file::toml_path_value(&path)` 或
//! `toml_basic_string_escape(&path.to_string_lossy())`，或 TOML 单引号字面量。

use std::fs;
use std::path::{Path, PathBuf};

const TOML_PATH_KEYS: &[&str] = &[
  "tls_cert_path",
  "tls_key_path",
  "ca_cert_path",
  "https_cert_path",
  "https_key_path",
  "client_cert_path",
  "client_key_path",
  "storage_dir",
  "registry_file",
  "ledger_dir",
  "audit_log",
  "dns_hook",
  "upstream_ca_cert_path",
];

const ALLOWED_HELPERS: &[&str] = &[
  "toml_path_value(",
  "toml_basic_string_escape(",
  "toml_escape_path(",
];

fn raw_string_end(src: &[u8], start: usize) -> Option<(usize, usize)> {
  // 识别 r"..." / r#"..."# / br#"..."# / cr#"..."#；返回 (引号位置, # 数量)。
  let mut i = start;
  if matches!(src.get(i), Some(b'b' | b'c')) {
    i += 1;
  }
  if src.get(i) != Some(&b'r') {
    return None;
  }
  i += 1;
  let mut hashes = 0usize;
  while src.get(i) == Some(&b'#') {
    hashes += 1;
    i += 1;
  }
  if src.get(i) == Some(&b'"') {
    Some((i, hashes))
  } else {
    None
  }
}

fn skip_raw_string(src: &[u8], quote_pos: usize, hashes: usize) -> usize {
  let mut i = quote_pos + 1;
  while i < src.len() {
    if src[i] == b'"' {
      let mut ok = true;
      for h in 0..hashes {
        if src.get(i + 1 + h) != Some(&b'#') {
          ok = false;
          break;
        }
      }
      if ok {
        return i + 1 + hashes;
      }
    }
    i += 1;
  }
  src.len()
}

fn skip_quoted(src: &[u8], start: usize, quote: u8) -> usize {
  let mut i = start + 1;
  while i < src.len() {
    if src[i] == b'\\' {
      i += 2;
      continue;
    }
    if src[i] == quote {
      return i + 1;
    }
    i += 1;
  }
  src.len()
}

fn skip_trivia(src: &[u8], mut i: usize) -> usize {
  loop {
    while i < src.len() && src[i].is_ascii_whitespace() {
      i += 1;
    }
    if src[i..].starts_with(b"//") {
      while i < src.len() && src[i] != b'\n' {
        i += 1;
      }
      continue;
    }
    if src[i..].starts_with(b"/*") {
      let mut depth = 1usize;
      i += 2;
      while i < src.len() && depth > 0 {
        if src[i..].starts_with(b"/*") {
          depth += 1;
          i += 2;
        } else if src[i..].starts_with(b"*/") {
          depth -= 1;
          i += 2;
        } else {
          i += 1;
        }
      }
      continue;
    }
    break;
  }
  i
}

/// 提取 `format!`/`format_args!`/`write!`/`writeln!` 宏体（含括号），跳过字符串与注释。
fn extract_format_macros(src: &str) -> Vec<String> {
  let bytes = src.as_bytes();
  let mut out = Vec::new();
  let mut i = 0usize;
  while i < bytes.len() {
    i = skip_trivia(bytes, i);
    if i >= bytes.len() {
      break;
    }
    if let Some((quote_pos, hashes)) = raw_string_end(bytes, i) {
      i = skip_raw_string(bytes, quote_pos, hashes);
      continue;
    }
    if bytes[i] == b'"' {
      i = skip_quoted(bytes, i, b'"');
      continue;
    }
    if bytes[i] == b'\'' {
      // 字符字面量（'x'、'\n'）跳过；生命周期不处理。
      if bytes.get(i + 2) == Some(&b'\'') {
        i += 3;
        continue;
      }
      if bytes.get(i + 1) == Some(&b'\\')
        && let Some(off) = bytes[i + 2..].iter().position(|&b| b == b'\'')
      {
        i = i + 2 + off + 1;
        continue;
      }
      i += 1;
      continue;
    }
    let rest = &src[i..];
    let matched = ["format!", "format_args!", "write!", "writeln!"]
      .into_iter()
      .find(|name| rest.starts_with(name));
    let Some(name) = matched else {
      i += 1;
      continue;
    };
    let mut j = i + name.len();
    j = skip_trivia(bytes, j);
    if bytes.get(j) != Some(&b'(') {
      i += 1;
      continue;
    }
    let start = i;
    let mut depth = 0usize;
    let mut k = j;
    while k < bytes.len() {
      if let Some((quote_pos, hashes)) = raw_string_end(bytes, k) {
        k = skip_raw_string(bytes, quote_pos, hashes);
        continue;
      }
      if bytes[k] == b'"' {
        k = skip_quoted(bytes, k, b'"');
        continue;
      }
      if bytes[k..].starts_with(b"//") {
        while k < bytes.len() && bytes[k] != b'\n' {
          k += 1;
        }
        continue;
      }
      if bytes[k..].starts_with(b"/*") {
        k = skip_trivia(bytes, k);
        continue;
      }
      if bytes[k] == b'(' {
        depth += 1;
      } else if bytes[k] == b')' {
        depth -= 1;
        if depth == 0 {
          k += 1;
          out.push(src[start..k].to_string());
          i = k;
          break;
        }
      }
      k += 1;
    }
    if k >= bytes.len() {
      i += 1;
    }
  }
  out
}

fn has_toml_path_assignment(body: &str) -> bool {
  for key in TOML_PATH_KEYS {
    let mut from = 0usize;
    while let Some(pos) = body[from..].find(key) {
      let after = from + pos + key.len();
      let mut rest = body[after..].chars().skip_while(|c| c.is_whitespace());
      if rest.next() == Some('=') && rest.next() != Some('=') {
        return true;
      }
      from = after;
    }
  }
  false
}

fn forbidden_path_conversions(body: &str) -> Vec<String> {
  let mut out = Vec::new();
  for pat in [".display()", ".to_string_lossy()"] {
    let mut from = 0usize;
    while let Some(pos) = body[from..].find(pat) {
      let at = from + pos;
      let start = at.saturating_sub(160);
      let prefix = &body[start..at];
      let allowed = ALLOWED_HELPERS.iter().any(|h| prefix.contains(h));
      if !allowed {
        let mut end = (at + pat.len() + 60).min(body.len());
        while end > at && !body.is_char_boundary(end) {
          end -= 1;
        }
        let snippet = body[at..end].replace(['\n', '\r'], " ");
        out.push(format!("{pat}: {snippet}"));
      }
      from = at + pat.len();
    }
  }
  out
}

fn find_violations_in_source(path: &str, source: &str) -> Vec<String> {
  let mut out = Vec::new();
  for body in extract_format_macros(source) {
    if !has_toml_path_assignment(&body) {
      continue;
    }
    for detail in forbidden_path_conversions(&body) {
      out.push(format!("{path}: {detail}"));
    }
  }
  out
}

/// `dns_hook` 是唯一用 `Path::is_absolute()` 校验的字段，硬编码的 Unix 绝对路径在 Windows 上
/// 校验必败。拦截 `dns_hook: Some("/...")`、`dns_hook = Some("/...")`、`dns_hook = "/..."`
/// （含写在 TOML 文本里的字面量）；按平台构造的值（函数调用、格式化参数）不会被命中。
fn find_hardcoded_unix_dns_hook(path: &str, source: &str) -> Vec<String> {
  // 去掉 // 注释：注释里的示例不算违规；字符串字面量保留（TOML 文本里的字面量正是要拦截的）。
  let code = source
    .lines()
    .map(|line| match line.find("//") {
      Some(i) => &line[..i],
      None => line,
    })
    .collect::<Vec<_>>()
    .join("\n");
  let source = code.as_str();
  let mut out = Vec::new();
  let bytes = source.as_bytes();
  let mut from = 0;
  while let Some(pos) = source[from..].find("dns_hook") {
    let at = from + pos;
    from = at + "dns_hook".len();
    let word_start = at == 0 || {
      let b = bytes[at - 1];
      !(b.is_ascii_alphanumeric() || b == b'_')
    };
    if !word_start {
      continue;
    }
    let rest = &source[from..source.len().min(from + 80)];
    let after = rest.trim_start();
    let (after, is_assign) = match after.strip_prefix('=') {
      Some(r) => (r, true),
      None => (after.strip_prefix(':').unwrap_or(after), false),
    };
    let after = after.trim_start();
    let value = match after.strip_prefix("Some(") {
      Some(r) => r.trim_start(),
      None if is_assign => after,
      None => continue,
    };
    if let Some(v) = value.strip_prefix('"')
      && v.starts_with('/')
    {
      out.push(format!(
        "{path}: dns_hook 硬编码 Unix 绝对路径（Windows 上 Path::is_absolute() 为 false，校验必败）；请按平台构造，例如 cfg!(windows) 时给出盘符路径"
      ));
    }
  }
  out
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
  let Ok(entries) = fs::read_dir(dir) else {
    return;
  };
  for entry in entries.flatten() {
    let path = entry.path();
    let name = entry.file_name();
    let name = name.to_string_lossy();
    if path.is_dir() {
      if matches!(
        name.as_ref(),
        "target" | ".git" | "node_modules" | "dist" | "test-results" | "playwright-report"
      ) {
        continue;
      }
      collect_rs_files(&path, out);
    } else if name.ends_with(".rs") {
      out.push(path);
    }
  }
}

#[test]
fn guard_catches_unsafe_interpolation_and_allows_helpers() {
  let bad = r#"
    let toml = format!("client_cert_path = \"{}\"\n", certs.join("client.crt").display());
  "#;
  let violations = find_violations_in_source("sample.rs", bad);
  assert_eq!(violations.len(), 1, "violations={violations:?}");

  let bad_lossy = r#"
    let toml = format!("dns_hook = \"{}\"\n", hook.to_string_lossy());
  "#;
  assert_eq!(find_violations_in_source("sample.rs", bad_lossy).len(), 1);

  let allowed = r#"
    let toml = format!("dns_hook = \"{}\"\n", toml_path_value(&hook));
    let other = format!("tls_cert_path = \"{}\"\n", toml_basic_string_escape(&path.to_string_lossy()));
  "#;
  assert!(find_violations_in_source("sample.rs", allowed).is_empty());
}

#[test]
fn guard_catches_hardcoded_unix_dns_hook() {
  let bad_literals = [
    r#"let dns = AcmeConfig { dns_hook: Some("/usr/local/bin/hook".into()), ..Default::default() };"#,
    r#"cfg.dns_hook = Some("/opt/intrax/hook".into());"#,
    r#"cfg.dns_hook = "/usr/local/bin/hook".to_string();"#,
    // 外层用两个 #，才能在示例里嵌套一段 TOML 原始字符串。
    r##"let toml = r#"[acme]
challenge = "dns-01"
dns_hook = "/usr/local/libexec/hook"
"#;"##,
  ];
  for bad in bad_literals {
    assert_eq!(
      find_hardcoded_unix_dns_hook("sample.rs", bad).len(),
      1,
      "sample={bad}"
    );
  }

  let allowed = r#"
    let dns = AcmeConfig { dns_hook: Some(abs_dns_hook()), ..Default::default() };
    cfg.dns_hook = Some(hook_path.to_string_lossy().into_owned());
    let toml = format!("dns_hook = \"{}\"\n", toml_path_value(&hook_path));
    // dns_hook: Some("/not-code") 仅出现在注释里也不应影响判断。
    let unrelated = "x_dns_hook = \"/kept\"".to_string();
  "#;
  assert!(
    find_hardcoded_unix_dns_hook("sample.rs", allowed).is_empty(),
    "按平台构造、注释与无关键名后缀的写法不应命中"
  );
}

#[test]
fn workspace_has_no_unescaped_toml_path_interpolation() {
  let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
  let mut files = Vec::new();
  collect_rs_files(&root, &mut files);
  assert!(
    !files.is_empty(),
    "no rust files found under {}",
    root.display()
  );
  let mut violations = Vec::new();
  for file in files {
    let Ok(source) = fs::read_to_string(&file) else {
      continue;
    };
    let rel = file
      .strip_prefix(&root)
      .unwrap_or(&file)
      .to_string_lossy()
      .replace('\\', "/");
    violations.extend(find_violations_in_source(&rel, &source));
    // 本文件里的反例写在原始字符串中，新守卫按文本扫描，需跳过自身。
    if !rel.ends_with("tests/toml_path_guard.rs") {
      violations.extend(find_hardcoded_unix_dns_hook(&rel, &source));
    }
  }
  assert!(
    violations.is_empty(),
    "发现未转义路径写入 TOML 基本字符串或硬编码 Unix 绝对路径的 dns_hook（请使用 toml_path_value/toml_basic_string_escape、TOML 单引号字面量或按平台构造的绝对路径）：\n{}",
    violations.join("\n")
  );
}
