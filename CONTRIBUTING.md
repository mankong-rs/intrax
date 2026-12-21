# Contributing to intrax

Thanks for your interest in improving intrax. Please read this file together
with [AGENTS.md](AGENTS.md), [README.md](README.md), and
[docs/development-workflow.md](docs/development-workflow.md) before opening a
pull request.

## Development Setup

Requirements:

- Rust 1.88+ (the workspace MSRV is declared in `Cargo.toml`)
- A C compiler for `ring`
- Node.js + npm for `web/` (first build or frontend changes)

```bash
cargo build --locked -p intrax-server -p intrax-client
cargo test --workspace --locked --no-fail-fast
cd web && npm ci && npm run check && npm run test && npm run build
```

## Branches and Commits

- Start new versions/features from the latest `main` on a topic branch such as
  `feat/vX.Y-<topic>` (for example `feat/v0.15-client-enrollment`); bug fixes
  use `fix/<topic>`; documentation/build-only changes may use `docs/<topic>` or
  `build/<topic>`.
- Keep changes focused, commit early in small steps, and push regularly.
- Use Conventional Commits (`feat(scope): ...`, `fix(scope): ...`,
  `docs: ...`, `test(...): ...`, `build(...): ...`).
- Never commit tokens, private keys, private test host addresses, proxy
  settings, or other environment-specific secrets.

## Validation Before a Pull Request

Run the locally available checks, all with `--locked` where supported:

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked --no-fail-fast
cargo deny check

cd web
npm run check
npm run test
npm run build
cd ..
```

Linux-only changes (`crates/intrax-io/src/linux/`, kTLS, splice, fd/socket
behavior) must also be compiled and tested on a real Linux environment. See
`docs/development-workflow.md` for the required integration tests and
`probe`/`probe_basic` skip handling; do not treat a skipped test as a pass.

## Configuration, Protocol, and UI Changes

- Update config structs/parsing, both packaging examples
  (`packaging/server.toml.example`, `packaging/client.toml.example`), and
  `README.md` / `docs/usage.md` together when fields or defaults change.
- Keep `README.md` as the concise overview/quick start and config reference;
  put long guides, release history and verification records in `docs/usage.md`,
  `docs/development-workflow.md`, `docs/roadmap.md`, `CHANGELOG.md` and
  `docs/experiments/`.
- Do not enable experimental or unverified capabilities by default.
- Frontend changes must use shadcn CLI official components/blocks and the
  official neutral theme; run `npm run check`, `npm run test`, and
  `npm run build` after changing `web/`.
- Add tests for new behavior, protocol edge cases, failure fallback paths, and
  concurrent resource cleanup.

## Reporting Security Issues

Please follow [SECURITY.md](SECURITY.md) and avoid posting vulnerability
details in public issues.

## License

By contributing, you agree that your contributions are licensed under the MIT
License (see [LICENSE](LICENSE)).


## 测试与跨平台注意事项

- 禁止把 `Path::display()`/`to_string_lossy()` 等文件系统路径直接拼进 TOML 基本字符串
  （双引号）；请使用 `intrax_control::config_file::toml_path_value` 或
  `toml_basic_string_escape`，或 TOML 单引号字面量。Windows 反斜杠会被 TOML 当作转义。
- 需要平台绝对路径的测试按平台构造（Unix `/tmp/...`，Windows `C:\...`）；Unix 权限/
  可执行位断言用 `#[cfg(unix)]`。
- `crates/intrax-control/tests/toml_path_guard.rs` 会扫描仓库拦截上述问题；最终发布
  commit SHA 需通过一次 Ubuntu/macOS/Windows 完整 CI，发布顺序见 `docs/development-workflow.md`。
