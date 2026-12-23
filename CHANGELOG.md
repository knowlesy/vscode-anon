# Changelog

All notable changes to the "tab-anonymizer" extension will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.1.2] - 2026-12-23

### Added
- Works in folders you haven't trusted (Restricted Mode). Settings from the folder are ignored there, so it can't turn redaction off.

### Changed
- README: a screenshot replaces the logo, and the outdated build badge is gone.

## [1.1.1] - 2026-12-22

### Security
These could be left readable in the copy by 1.1.0 and earlier. Check anything you shared.
- Values of prefixed names: `DB_PASSWORD=`, `dbPassword:`, `API_TOKEN=`, `SECRET_KEY=`, `aws_secret_access_key=`.
- Names that go on after the keyword (`PASSWORD_PROD=`, `SECRET_KEY_BASE=`, `PASSWORD2=`), and `passphrase`. Settings such as `TOKEN_URL=` and `token_count:` are kept.
- Passwords in XML (`<password>…</password>`) and in name/value pairs (`name: DB_PASSWORD` then `value: …`).
- Keys from Stripe, GitLab, Google, SendGrid, Shopify, Hugging Face, Databricks, Vault, Terraform Cloud, Twilio, Azure and Telegram.
- The rest of a quoted password after a space, comma, semicolon or other quote mark, and quoted passwords under four characters.
- `user:pass@` in URIs other than http and the listed databases (`rediss://`, `ftp://`, `sqlserver://`), or with an empty user name.
- `bearer` tokens in lower case, `Authorization: Basic` credentials, temporary AWS key IDs (`ASIA…`), PGP private keys, and private keys whose `END` line is missing.
- IPv6 addresses with one group before `::` (`fe80::1`) and `::1`.
- IPs, UUIDs, MACs, cards, SSNs and keys joined to other text with an underscore (`host_192.168.1.5`).
- Card numbers followed by an expiry date or CVV, or preceded by another number.
- Accented letters at the start of an email address.
- Custom keywords in dotted names without a digit or hyphen (`portal.contoso.com`).

### Fixed
- Times such as `18:12:00` are no longer turned into IPv6 addresses.
- Running the command twice on one file replaces the earlier copy instead of adding to it.
- File names containing `#`, `?` or `%` keep their full name.
- Choosing a tab that isn't text shows an error instead of anonymizing a different file.
- Very long dotted lines no longer freeze the extension.

### Changed
- New icon.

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
