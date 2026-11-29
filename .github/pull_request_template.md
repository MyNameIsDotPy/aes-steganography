## What & why

<!-- What does this change and why? Link the issue if there is one. -->

## How it was tested

- [ ] `cargo fmt --all --check`
- [ ] `cargo clippy --all-targets -- -D warnings`
- [ ] `cargo test`

## Format / compatibility

- [ ] Does not change the stego format (positions, KDF params, header, payload layout)
- [ ] If it does: version byte bumped and old images still decode (or the break is documented)
