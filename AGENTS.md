# FFI safety

- Check BoringSSL source for pointer nullability before calling
  `slice::from_raw_parts(_mut)`, including when length is zero.
- Slice pointers must be non-null even when length is zero.
- Bind retained method tables as `&'static` to prove const promotion occurred.
- Review handwritten `ERR_PACK` and `ERR_GET_*` compatibility helpers whenever
  BoringSSL is updated. Code in `boring` must not call `ERR_GET_FUNC`.

# SSL callbacks

- Check BoringSSL source to determine which context owns each callback after
  context swaps.
- Callbacks copied into an SSL use its session context.
- Context-selected callbacks use and retain the selected context.

# SSL X.509

- New `Result`-returning functions that require X.509 support must return a
  synthetic error when the context does not support X.509 instead of panicking.
- New `Result`-returning functions that require mutable access to a context's
  certificate store must return a synthetic error when the store cannot be
  mutated instead of panicking.
