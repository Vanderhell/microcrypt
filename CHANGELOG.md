# Changelog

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
