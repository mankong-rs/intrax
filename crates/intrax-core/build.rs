use std::process::Command;

fn main() {
  println!("cargo:rerun-if-env-changed=INRAX_GIT_SHA");
  if let Ok(target) = std::env::var("TARGET") {
    println!("cargo:rustc-env=INRAX_BUILD_TARGET={target}");
  }
  if let Ok(profile) = std::env::var("PROFILE") {
    println!("cargo:rustc-env=INRAX_BUILD_PROFILE={profile}");
  }

  let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
    .parent()
    .and_then(|p| p.parent());
  let Some(root) = root else { return };
  let git = root.join(".git");
  if !git.exists() {
    return;
  }
  println!("cargo:rerun-if-changed={}", git.join("HEAD").display());

  let sha = std::env::var("INRAX_GIT_SHA")
    .ok()
    .map(|s| s.trim().to_string())
    .filter(|s| valid_sha(s))
    .or_else(|| {
      let out = Command::new("git")
        .args(["rev-parse", "--short=12", "HEAD"])
        .current_dir(root)
        .output()
        .ok()?;
      if !out.status.success() {
        return None;
      }
      let s = String::from_utf8(out.stdout).ok()?;
      let s = s.trim().to_string();
      valid_sha(&s).then_some(s)
    });
  if let Some(sha) = sha {
    println!("cargo:rustc-env=INRAX_GIT_SHA={sha}");
  }
}

fn valid_sha(s: &str) -> bool {
  !s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_hexdigit())
}
