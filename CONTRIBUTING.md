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

Any change to how positions are derived (ChaCha20 keystream, Fisher-Yates, Argon2 parameters) breaks every existing stego image. Those changes need a format version bump.
