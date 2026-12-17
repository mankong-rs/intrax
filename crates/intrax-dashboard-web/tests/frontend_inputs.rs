#[path = "../frontend_inputs.rs"]
mod frontend_inputs;

#[test]
fn build_fingerprint_tracks_config_assets_and_deleted_sources() {
  let dir = std::env::temp_dir().join(format!("intrax-build-inputs-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(dir.join("src")).unwrap();
  std::fs::write(dir.join("src/app.ts"), "original").unwrap();
  let first = frontend_inputs::fingerprint(&dir).unwrap();
  assert_eq!(first, frontend_inputs::fingerprint(&dir).unwrap());
  for input in [
    "index.html",
    "vite.config.ts",
    "tsconfig.json",
    "package-lock.json",
  ] {
    std::fs::write(dir.join(input), "changed").unwrap();
    assert_ne!(
      first,
      frontend_inputs::fingerprint(&dir).unwrap(),
      "{input}"
    );
    std::fs::remove_file(dir.join(input)).unwrap();
    assert_eq!(first, frontend_inputs::fingerprint(&dir).unwrap());
  }
  std::fs::create_dir(dir.join("public")).unwrap();
  std::fs::write(dir.join("public/logo.svg"), "asset").unwrap();
  assert_ne!(first, frontend_inputs::fingerprint(&dir).unwrap());
  std::fs::remove_dir_all(dir.join("public")).unwrap();
  std::fs::rename(dir.join("src/app.ts"), dir.join("src/renamed.ts")).unwrap();
  assert_ne!(first, frontend_inputs::fingerprint(&dir).unwrap());
  std::fs::remove_file(dir.join("src/renamed.ts")).unwrap();
  assert_ne!(first, frontend_inputs::fingerprint(&dir).unwrap());
  std::fs::remove_dir_all(dir).unwrap();
}
