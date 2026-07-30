# Changelog

All notable changes to the "tab-anonymizer" extension will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.0] - 2026-07-30

### Added
- `tabAnonymizer.totalDomainObfuscation` (default `false`) gates wholesale domain rewriting; internal FQDNs and email domains are now left intact unless a custom keyword matches them.
- Email domains follow the custom keyword dictionary — `john.doe@contoso.com` → `user.name1@testltd.com`.
- `tabAnonymizer.preserveRoleEmails` / `tabAnonymizer.roleEmailAccounts`: role and shared mailboxes (`support`, `info`, `noreply`, …) keep their local-part.

### Changed
- Email local-parts become numbered personas preserving their shape (`john.doe` → `user.name1`, `jdoe` → `user1`) instead of hashed handles; one persona per person across all domains.
- IPs, IPv6 addresses, UUIDs and MACs are now allocated **sequentially in order of first appearance** (`10.0.0.1`, `fd00::1`, `…-000000000001`, `00:00:00:00:00:00`) rather than hashed, making distinct entities countable at a glance.
- PEM / SSH private key blocks keep their `BEGIN`/`END` markers and indentation, redacting only the key material.
- Repeated-digit runs are no longer treated as credit cards.

### Removed
- `tabAnonymizer.anonymizeFQDNs` — superseded by `tabAnonymizer.totalDomainObfuscation` (note the inverted default).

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
