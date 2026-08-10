# Changelog

## [3.0.1] - 2026-08-10

### Changed
- Removed the non-functional `MICROCRYPT_BUILD_EXAMPLES` CMake option.
- Corrected release metadata after the 3.0.0 tag publication.

## [3.0.0] - 2026-08-10

### Breaking
- `mcrypt_hmac_sha256_t` changed layout. Recompile consumers against 3.0.0.

### Changed
- Reduced `mcrypt_hmac_sha256_t` from 320 B to 192 B (-128 B, -40%) by
  removing persistent `key_block` and `inner_pad`; key-derived temporary data
  is cleared after HMAC initialization while `outer_pad` remains through final.
- Replaced SHA-256's 64-word message schedule with a cleared 16-word circular
  schedule. On the measured GCC 13.3.0 toolchain, transform stack changed from
  368 B to 192 B and object `.text` changed from 14,581 B to 14,517 B.
- SHA/HMAC throughput may be lower for large inputs in exchange for
  substantially reduced persistent RAM and SHA stack footprint.

## [2.1.0] - 2026-08-10

### Added
- AES-128-GCM with 96-bit nonces, 128-bit tags, AAD, and authentication before decryption.

### Changed
- The library is explicitly static-only; installed CMake package files are relocatable.
- Added SHA temporary-state clearing and rejects an invalid SHA buffer length of 64 bytes.
- Expanded GCM fuzz length decoding to cover AAD through 512 bytes and payloads through 2048 bytes.

### Verification
- NIST, OpenSSL, and Wycheproof AES-GCM coverage; 32-bit and s390x big-endian runtime verification.
## [2.0.0] - 2026-06-25

### Changed
- Replaced void crypto entry points with checked status-returning APIs.
- Added explicit lifecycle validation for SHA-256, HMAC-SHA256, and AES-128 contexts.
- Added secure clearing and constant-time MAC comparison helpers.
- Documented CBC as confidentiality-only and not an authentication scheme.
- Added installable CMake package exports for `microcrypt::microcrypt`.

### Added
- Checked HMAC verification API.
- Build-system options for tests, strict warnings, differential tests, fuzz smoke, examples, legacy compatibility, and CBC enablement.
- Security and verification documentation.
- Release workflow, issue templates, cookbook examples, and release/process documentation.
- OpenSSL-backed differential test coverage when libcrypto is available.
