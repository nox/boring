# Vendored BoringSSL build

This crate provides the vendored BoringSSL native library used by
[`boring-sys`](https://docs.rs/boring-sys). Most applications should depend on
the higher-level [`boring`](https://docs.rs/boring) crate instead.

Its build script emits the native link directives for BoringSSL builds it
performs. `boring-sys` handles linking when a pre-built library is selected.

Building the bundled sources for x86 or x86_64 Windows targets requires
[NASM](https://www.nasm.us/) to be installed and available in `PATH`.
