# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to the following versioning pattern:

Given a version number MAJOR.MINOR.PATCH, increment:

- MAJOR version when **breaking changes** are introduced;
- MINOR version when **backwards compatible changes** are introduced;
- PATCH version when backwards compatible bug **fixes** are implemented.


## [Unreleased]

## [0.2.0] - 2026-12-17
### Added
- secp384r1 (P-384) curve, signing and verifying with SHA-384 by default
- prime256v1 (P-256) curve, signing and verifying with SHA-256
- `STARKECDSA_CURVE_SECP256K1`, `STARKECDSA_CURVE_PRIME256V1` and `STARKECDSA_CURVE_SECP384R1` curve ids
- Seven entry points: `starkecdsa_curve_name`, `starkecdsa_private_key_new_on_curve`, `starkecdsa_private_key_from_string_on_curve`, `starkecdsa_private_key_curve`, `starkecdsa_public_key_from_string_on_curve`, `starkecdsa_public_key_from_compressed_on_curve` and `starkecdsa_public_key_curve`; the entry points without `_on_curve` still mean secp256k1
- The new entry points are exported under the `STARKECDSA_1.1` symbol version, so a binary built against them refuses to load on an older libstarkecdsa 1.x
- Wycheproof ECDSA vectors for secp256k1, prime256v1 and secp384r1, and negative tests for the signature and key DER readers
### Changed
- OpenSSL libcrypto 3.0 or later is now a runtime dependency (libsecp256k1 still serves secp256k1), for prime256v1 and secp384r1
- `starkecdsa_private_key_from_pem`, `starkecdsa_private_key_from_der`, `starkecdsa_public_key_from_pem` and `starkecdsa_public_key_from_der` load prime256v1 and secp384r1 keys, taking the curve from the key's OID, instead of failing with STARKECDSA_ERROR_CURVE. On a secp384r1 key `starkecdsa_public_key_to_string` returns 192 hex characters (128 on the other two curves), `starkecdsa_public_key_to_compressed` 98 (66 on the other two), and `starkecdsa_private_key_to_string` 96 (64). Callers that assumed those sizes must check `starkecdsa_public_key_curve`
- `starkecdsa_sign` gives no recovery id on prime256v1 and secp384r1: `starkecdsa_signature_recovery_id` and `starkecdsa_signature_to_der` with `with_recovery_id = 1` return STARKECDSA_ERROR_RANGE for those signatures
- `starkecdsa_signature_to_der` no longer refuses r or s that is not below the order of secp256k1; it encodes whatever the signature holds, and `starkecdsa_verify` refuses it
- The signature range check against the key's curve moves from signature_from_der to verify; from_der refuses only zero, negative, zero-padded or wider-than-48-byte integers
- `starkecdsa_signature_from_der` now refuses r = 0 and s = 0 (STARKECDSA_ERROR_RANGE), which libsecp256k1's parser accepted
- Every prime256v1 and secp384r1 sign and verify rebuilds the OpenSSL EC_GROUP and re-imports the key. That is fine for SDK use; benchmark multi-threaded verification on OpenSSL 3.0.x before using the library in a server
### Fixed
- Every entry point that returns through an out parameter sets it to NULL, and out_len to 0, on every failure, including NULL arguments, as the header promises
- Decoded private-key PEM bodies are wiped on every base64 error path, and the PEM writer's base64 buffer on allocation failure

## [0.1.1] - 2026-10-27
### Fixed
- libstarkecdsa.a is built with -fPIC so shared libraries can link it on ELF

## [0.1.0] - 2026-09-15
### Added
- ECDSA sign and verify over secp256k1, hedged RFC 6979 nonces, low-s signatures
- Private and public keys from and to PEM, DER, hex and compressed hex
- Signatures from and to DER and base64, with the optional recovery byte
- C99 sources behind a C89-compatible public header, static and shared builds
- Shared build exports only the public entry points, enforced at link time
- One randomized libsecp256k1 context, created once and shared between threads
- Strict SEC1 and SubjectPublicKeyInfo readers: curve OID and public point required, trailing bytes rejected
- Canonical base64 only; private key material wiped through starkecdsa_free_secret
- Continuous integration on Linux and macOS with sanitizers and valgrind
