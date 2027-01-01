# Contributing to HivePost

Thanks for considering a contribution. HivePost is in early development, so
interfaces and repository layout may change.

## Ground rules

- Be respectful — see [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Keep public discussions public: use GitHub Issues and Pull Requests for
  design and code discussions.
- Do not include secrets, credentials, internal documents, or personal data in
  issues, pull requests, or commits.

## Reporting bugs and proposing changes

1. Search existing issues before opening a new one.
2. For bug reports, include: what you expected, what happened, steps to
   reproduce, and the version / commit you tested.
3. For substantial changes, open an issue first so the approach can be agreed
   before code is written.

## Pull requests

- Keep each pull request focused and reasonably small.
- Add or update tests for behavior changes.
- Make sure the checks configured in CI pass.
- Write commit messages in the imperative mood (e.g. `fix: handle empty queue`).

## Repository layout & module boundaries

- `packages/core` — kernel: event log, manifests, plugin host, vault, backup/sync
  primitives, action gate, publisher registry.
- `packages/workspace-core` / `packages/workspace-wasm` — workspace encryption and
  browser WASM primitives.
- `packages/host` — generic host/shell: site layout & config, theme assembly,
  app manifest catalog, blocks, host HTTP API, generic workbench assets.
- `packages/server` — generic server host: PostgreSQL platform foundation,
  site directory install wizard, public site, member studio/workspace/Agent
  workbench, admin console, upgrades, backups, integrations.
- `xtask` — repository tooling (`verify-template`, `package-server`).
- `docs/` — see [docs/README.md](docs/README.md) for the documentation map.

Keep `packages/{core,host,server}/src`, `packages/host/workbench` and
`packages/workspace-core/src` free of product-domain names or product-specific
literals; products integrate only through the extension points described in
[docs/extensions.md](docs/extensions.md) §7 and `AGENTS.md`.

## Local checks

Run these before opening a pull request (CI runs the same gates):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -j 1
cargo run -p xtask -- verify-template
git diff --check
```

The platform and site integration tests need a real PostgreSQL 17. Either point
the test fixtures at a PostgreSQL `bin` directory:

```bash
HIVEPOST_TEST_PG_BIN=/path/to/pg17/bin cargo test --workspace -j 1
```

or provide a superuser connection string to create temporary databases:

```bash
HIVEPOST_TEST_ADMIN_DATABASE_URL=postgres://postgres@127.0.0.1:5432/postgres?sslmode=disable cargo test --workspace -j 1
```

Front-end assets live in `packages/server/src/platform/web_app/*.{js,css}` and
are embedded into the server binary at compile time. After editing them, run
`node --check <file>.js` on each touched script and rebuild
`cargo build -p hivepost-server --bins` before trying the change in a browser.

## Documentation updates

- Append one 4–5 line entry to the top of [docs/journal.md](docs/journal.md) for
  every completed slice (what / verified / commit / next). Do not write
  progress notes into other repositories.
- Long-lived contract changes belong in
  [docs/architecture-baseline.md](docs/architecture-baseline.md) and the
  matching topical doc under `docs/`; user-visible behavior changes go into both
  the English and Chinese halves of `README.md`.
- [docs/README.md](docs/README.md) explains which document owns which facts.

## License and sign-off

By contributing, you agree that your contributions are licensed under the
[Apache License, Version 2.0](LICENSE).

Every commit must be signed off under the Developer Certificate of Origin
(DCO 1.1). Sign your commits with:

```bash
git commit -s
```

The sign-off certifies you wrote the contribution or otherwise have the right
to submit it under this project's license.

For substantial contributions, maintainers may ask for a Contributor License
Agreement (CLA) before merging.

## Security

Do **not** report security vulnerabilities in public issues. See
[SECURITY.md](SECURITY.md).
