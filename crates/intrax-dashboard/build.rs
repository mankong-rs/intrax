//! 当 web/dist 缺失或前端源变更时，自动构建前端产物。

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::SystemTime;

fn newest_mtime(dir: &Path) -> Option<SystemTime> {
  let mut newest: Option<SystemTime> = None;
  let mut stack = vec![dir.to_path_buf()];
  while let Some(d) = stack.pop() {
    let Ok(entries) = std::fs::read_dir(&d) else {
      continue;
    };
    for e in entries.flatten() {
      let p = e.path();
      if p.is_dir() {
        if p.file_name().and_then(|s| s.to_str()) == Some("node_modules") {
          continue;
        }
        stack.push(p);
      } else if let Ok(m) = e.metadata().and_then(|m| m.modified()) {
        if newest.is_none_or(|n| m > n) {
          newest = Some(m);
        }
      }
    }
  }
  newest
}

fn has(cmd: &str) -> bool {
  Command::new(cmd)
    .arg("--version")
    .output()
    .map(|o| o.status.success())
    .unwrap_or(false)
}

fn run(web: &Path, prog: &str, args: &[&str]) -> bool {
  Command::new(prog)
    .args(args)
    .current_dir(web)
    .status()
    .map(|s| s.success())
    .unwrap_or(false)
}

fn main() {
  let web = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../web");
  for p in [
    "src",
    "index.html",
    "package.json",
    "vite.config.ts",
    "package-lock.json",
    "pnpm-lock.yaml",
  ] {
    println!("cargo:rerun-if-changed={}", web.join(p).display());
  }

  let dist = web.join("dist/index.html");
  let need = match (std::fs::metadata(&dist), newest_mtime(&web.join("src"))) {
    (Err(_), _) => true,
    (Ok(dm), Some(src)) => dm.modified().map(|d| src > d).unwrap_or(true),
    _ => false,
  };
  if !need {
    return;
  }

  // 优先 Vite+ 全局 CLI，其次 pnpm/npm/npx 回退。
  let ok = if has("vp") {
    run(&web, "vp", &["install"]) && run(&web, "vp", &["build"])
  } else if web.join("pnpm-lock.yaml").exists() && has("pnpm") {
    run(&web, "pnpm", &["install", "--frozen-lockfile"]) && run(&web, "pnpm", &["run", "build"])
  } else if has("npm") {
    run(&web, "npm", &["install", "--no-audit", "--no-fund"])
      && run(&web, "npm", &["run", "build"])
  } else if has("corepack") {
    run(&web, "corepack", &["pnpm", "install", "--frozen-lockfile"])
      && run(&web, "corepack", &["pnpm", "run", "build"])
  } else {
    panic!("构建 dashboard 前端需要 Vite+ (`vp`) 或 Node+包管理器；请安装后重试。");
  };

  if !ok {
    panic!("前端构建失败（见上方输出）");
  }
}
