# Contributing

## Workflow

`main` is protected: nobody pushes to it directly, admins included.

1. Branch from `main`: `git switch -c feat/lsb-matching` (prefixes: `feat/`, `fix/`, `docs/`, `ci/`, `refactor/`, `test/`).
2. Commit and push the branch: `git push -u origin feat/lsb-matching`.
3. Open a pull request: `gh pr create --fill`.
4. CI must pass (the **CI success** check): format, clippy, tests on Linux/Windows/macOS, and `cargo audit`.
5. Squash-merge. The branch is deleted automatically.

Run the same checks locally before pushing:

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Frontend and API

The teaching site lives in `web/` (React + Vite) and talks to `server/` (axum over the library).

Everything in containers:

```sh
docker compose up --build        # http://localhost:8080  (WEB_PORT=… to change it)
```

For development, with hot reload:

```sh
PORT=8080 cargo run -p stego-server      # API
cd web && npm ci && npm run dev          # http://localhost:5173, proxies /api to :8080
```

Before pushing frontend changes, `cd web && npm run build` (typecheck + build) must pass.

## Releases

1. Bump `version` in `Cargo.toml` on a branch and merge it.
2. Tag `main` and push the tag:

   ```sh
   git switch main && git pull
   git tag v0.1.0
   git push origin v0.1.0
   ```

3. The **Release** workflow builds Linux, Windows and macOS binaries and publishes a GitHub release with SHA-256 checksums.

## Dependencies

Dependabot opens weekly grouped PRs for Cargo crates and GitHub Actions. They go through the same CI.

## Stego format

Format v1 is defined in `src/stego.rs`. Any change to how keys or positions are derived breaks every existing stego image and needs a bump of `stego::VERSION`. That includes:

- Argon2 parameters, the application salt and the HKDF `info` labels (`src/crypto.rs`)
- the AES-256-CTR keystream, the rejection rule or the Fisher-Yates shuffle (`src/perm.rs`)
- the payload layout, the header or the bit order (`src/stego.rs`, `src/bits.rs`)

`perm::tests::aes256_ctr_known_answer` and `perm::tests::golden_positions` pin the position order: if one of them fails, the format changed.
