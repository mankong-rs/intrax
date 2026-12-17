//! 当 web/dist 缺失或前端源变更时，自动构建前端产物。

use std::path::{Path, PathBuf};
use std::process::Command;
mod frontend_inputs;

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
  for input in frontend_inputs::INPUTS {
    println!("cargo:rerun-if-changed={}", web.join(input).display());
  }
  println!("cargo:rerun-if-changed=frontend_inputs.rs");

  let fingerprint = frontend_inputs::fingerprint(&web).expect("read dashboard build inputs");
  let stamp = web.join("dist/.intrax-inputs");
  let need = !web.join("dist/index.html").is_file()
    || std::fs::read_to_string(&stamp).ok().as_deref() != Some(fingerprint.as_str());
  if !need {
    return;
  }

  // Follow the checked-in lockfile; installation must not rewrite dependency versions.
  let npm = if cfg!(windows) { "npm.cmd" } else { "npm" };
  let ok = if web.join("package-lock.json").exists() && has(npm) {
    run(&web, npm, &["ci", "--no-audit", "--no-fund"]) && run(&web, npm, &["run", "build"])
  } else if has("vp") {
    run(&web, "vp", &["install", "--frozen-lockfile"]) && run(&web, "vp", &["build"])
  } else if web.join("pnpm-lock.yaml").exists() && has("pnpm") {
    run(&web, "pnpm", &["install", "--frozen-lockfile"]) && run(&web, "pnpm", &["run", "build"])
  } else if has(npm) {
    run(&web, npm, &["ci", "--no-audit", "--no-fund"]) && run(&web, npm, &["run", "build"])
  } else if has("corepack") {
    run(&web, "corepack", &["pnpm", "install", "--frozen-lockfile"])
      && run(&web, "corepack", &["pnpm", "run", "build"])
  } else {
    panic!("构建 dashboard 前端需要 Vite+ (`vp`) 或 Node+包管理器；请安装后重试。");
  };

  if !ok {
    panic!("前端构建失败（见上方输出）");
  }
  std::fs::write(stamp, fingerprint).expect("save dashboard build fingerprint");
}
