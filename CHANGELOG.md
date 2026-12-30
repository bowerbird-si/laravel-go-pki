# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.1.0] - 2026-12-30

### Added

- Read encrypted PKCS#8 keys, write AES-256 envelopes, sign with ML-DSA seed keys, verify RSA-PSS signatures and match certificate host names.

- Encode and decode ASN.1 DER, PEM, keys and X.501 names.
- Issue and verify X.509 certificates, signing requests and attribute certificates.
- Validate certificate paths with explicit trust anchors.
- Register the framework-free implementation with Laravel 0.7.
