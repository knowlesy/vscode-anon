# Changelog

All notable changes to the "tab-anonymizer" extension will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-07-23

### Added
- Initial release of Tab Anonymizer.
- Added **Anonymize & Duplicate Tab** to the editor tab right-click menu (`editor/title/context`).
- Creates an unsaved, in-memory duplicate matching the source language mode; never writes to the original file.
- Deterministic per-session obfuscation engine with consistent surrogate mapping.
- Secret & high-entropy redaction: JWTs, Bearer tokens, AWS keys, GitHub PATs, SSH/PEM private keys, credential URIs.
- Deterministic IPv4 / IPv6 / CIDR mapping into RFC 1918 and unique-local ranges.
- Email, UUID/GUID, MAC address, credit-card (Luhn), and SSN anonymization.
- Internal FQDN suffix rewriting to a safe test domain.
- Case-preserving custom keyword dictionary (`tabAnonymizer.customKeywords`).
- Fully unit-tested engine plus an integration test suite.
