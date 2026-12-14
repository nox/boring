# boring

[![crates.io](https://img.shields.io/crates/v/boring.svg)](https://crates.io/crates/boring)

[BoringSSL](https://boringssl.googlesource.com/boringssl) is Google's fork of OpenSSL for Chrome/Chromium and Android.

This crate provides safe bindings for the Rust programming language and TLS adapters for [tokio](https://github.com/tokio-rs/tokio)
and [hyper](https://github.com/hyperium/hyper) built on top of it.

It supports [FIPS-compatible builds of BoringSSL](https://boringssl.googlesource.com/boringssl/+/master/crypto/fipsmodule/FIPS.md),
as well as [Post-Quantum crypto](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/)
and [Raw Public Key](https://docs.rs/boring/latest/boring/ssl/struct.SslRef.html#method.peer_pubkey) extensions.

## Documentation
 - Boring API: <https://docs.rs/boring>
 - tokio TLS adapters: <https://docs.rs/tokio-boring>
 - hyper HTTPS connector: <https://docs.rs/hyper-boring>
 - FFI bindings: <https://docs.rs/boring-sys>

## crates.io releases

Each crate has an independent version. Releases propagate through the dependency order `boring-sys`, `boring`, `tokio-boring`, and `hyper-boring`: releasing a crate also releases every crate after it with the same semantic bump level. A `hyper-boring` release therefore changes no upstream crate, while a `boring-sys` major release requires major releases of all four crates.

Run `scripts/release.sh` from a clean `master` branch with the exact new versions. Each version is passed as a named option; an omitted crate is not released. The supplied crates must form a downstream suffix and must all use the same semantic bump level. For example:

```console
scripts/release.sh --hyper-boring-version 5.8.0
scripts/release.sh \
  --boring-sys-version 6.0.0 \
  --boring-version 6.0.0 \
  --tokio-boring-version 6.0.0 \
  --hyper-boring-version 6.0.0
```

The script requires `cargo-release` and Python 3. By default, it verifies that the local branch matches the canonical repository and that the release branch and crate tags do not already exist. `--offline` skips those network checks and requires the previous release tags locally. The script creates `release/<crate>-<version>`, updates only the released crate versions and dependency requirements, refreshes `Cargo.lock`, and prepends one `RELEASE_NOTES` section per crate. A downstream crate with no direct changes records the upstream dependency versions that caused its release.

For a `v4.x` release, check out a clean, current `v4.x` branch in another worktree and run the `master` copy of the script with `--worktree <PATH>` and the same exact-version options. Crates can advance independently, but every supplied version must remain on major version 4. The first independent v4 release also migrates the branch away from its inherited shared workspace version.

A release PR contains exactly one commit. It is merged into `master` or `v4.x` using the repository's rebase-and-merge strategy, and its post-rebase merge commit must remain reachable from the selected target branch when publication starts.

Run **Actions → Publish to crates.io** from `master` with the target branch, merged PR number, and the same four optional exact versions. The workflow verifies the release plan and publishes only the selected crates in dependency order. After each crate is visible and checksum-verified on crates.io, the workflow creates its annotated `<crate>-v<version>` tag. A failed partial release therefore has tags only for crates that published successfully.

The most-upstream crate tag anchors one GitHub Release that tracks every crate in the release. The workflow can be rerun with the same inputs; existing crate versions and tags are accepted only when their checksums and commit targets match. A completed stable `master` release becomes Latest, while `v4.x` releases and prereleases never do. Pushing a tag alone does not publish a crate. The `crates-io` environment retains its required reviewers.

On a rerun, an existing non-yanked crate version is accepted only when its crates.io checksum matches the archive generated from the release commit. A checksum mismatch stops the release rather than associating an artifact from another source with this release.

Versions with a prerelease component, such as `5.4.0-rc.1`, are marked as GitHub prereleases and never become the repository's Latest release.

# Upgrading from `boring` v4

 * First update to boring 4.22 and ensure it builds without any deprecation warnings.
 * `pq-experimental` Cargo feature is no longer needed. Post-quantum crypto is enabled by default.
 * `fips-precompiled` Cargo feature has been merged into `fips`. Set `BORING_BSSL_FIPS_PATH` env var to use a precompiled library.
 * `fips-compat` Cargo feature has been renamed to `legacy-compat-deprecated` (4cb7e260a85b7)
 * `SslCurve` and `SslCurveNid` have been removed. Curve names are more stable and portable identifiers. Use `curve_name()` and `set_curves_list()`.
 * `Ssl::new_from_ref` -> `Ssl::new()`.
 * `X509Builder::append_extension2` -> `X509Builder::append_extension`.
 * `X509Store` is now cheaply cloneable, but immutable. `SslContextBuilder.cert_store_mut()` can't be used after `.set_cert_store()`. If you need `.cert_store_mut()`, either don't overwrite the default store, or use `.set_cert_store_builder()`.
 * `X509StoreBuilder::add_cert` takes a reference.
 * `hyper` 0.x support has been removed. Use `hyper` 1.x.

To support both v4 and v5, add `boring = ">=4.22,<6"` to `Cargo.toml`. If you need to auto-detect the version selected, add `boring-sys = ">=4.22,<6"` as a direct dependency, and in your `build.rs` check if `DEP_BORINGSSL_VERSION_MAJOR` env var is set to `5`. Versions older than 5.2.0 don't set it.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed under the terms of both the Apache License,
Version 2.0 and the MIT license without any additional terms or conditions.

## Accolades

The project is based on a fork of [rust-openssl](https://github.com/sfackler/rust-openssl).
