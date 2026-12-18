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
cargo test --workspace --locked
cd web && npm ci && npm run check && npm run test && npm run build
```

## Branches and Commits

- Start new features from the latest `main` on a topic branch, for example
  `feat/v0.8-production-acme`; bug fixes use `fix/<topic>`.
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
cargo test --workspace --locked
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
