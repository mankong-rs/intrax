use std::hash::{Hash, Hasher};
use std::path::Path;

pub const INPUTS: &[&str] = &[
  "src",
  "public",
  "index.html",
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "vite.config.ts",
  "tsconfig.json",
  "tsconfig.node.json",
  ".npmrc",
];

/// Hash paths as well as contents so additions, removals and renames invalidate
/// the embedded bundle, even when timestamps were preserved by a checkout.
pub fn fingerprint(web: &Path) -> std::io::Result<String> {
  fn visit(path: &Path, hash: &mut impl Hasher) -> std::io::Result<()> {
    match std::fs::metadata(path) {
      Ok(metadata) if metadata.is_dir() => {
        let mut entries = std::fs::read_dir(path)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
          entry.file_name().hash(hash);
          visit(&entry.path(), hash)?;
        }
      }
      Ok(_) => std::fs::read(path)?.hash(hash),
      Err(error) if error.kind() == std::io::ErrorKind::NotFound => "missing".hash(hash),
      Err(error) => return Err(error),
    }
    Ok(())
  }
  let mut hash = std::collections::hash_map::DefaultHasher::new();
  for input in INPUTS {
    input.hash(&mut hash);
    visit(&web.join(input), &mut hash)?;
  }
  Ok(format!("{:016x}", hash.finish()))
}
