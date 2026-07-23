// Configuration and shared types for the Tab Anonymizer engine.

/**
 * User-facing configuration, mirrored from the `tabAnonymizer.*` settings.
 */
export interface AnonymizerConfig {
    /** Deterministic key → value dictionary for embedded, case-preserving replacement. */
    customKeywords: Record<string, string>;
    /** Redact high-entropy strings, tokens, keys and credentials with `<redacted>`. */
    redactSecrets: boolean;
    /** Map IPv4 / IPv6 / CIDR addresses to deterministic RFC 1918 surrogates. */
    anonymizeIPs: boolean;
    /** Replace email addresses with deterministically salted handles. */
    anonymizeEmails: boolean;
    /** Replace UUIDs / GUIDs with deterministic pseudo-UUIDs. */
    anonymizeUUIDs: boolean;
    /** Replace MAC addresses with standard documentation MACs. */
    anonymizeMACs: boolean;
    /** Mask credit-card numbers with test placeholders. */
    anonymizeCreditCards: boolean;
    /** Mask US Social Security Numbers with a test placeholder. */
    anonymizeSSNs: boolean;
    /** Replace internal FQDN suffixes with a safe test domain. */
    anonymizeFQDNs: boolean;
    /** Internal domain suffixes considered sensitive (e.g. `corp.internal`). */
    internalDomainSuffixes: string[];
    /** Test domain used to replace matched internal FQDN suffixes. */
    replacementDomainSuffix: string;
}

export const DEFAULT_CONFIG: AnonymizerConfig = {
    customKeywords: {},
    redactSecrets: true,
    anonymizeIPs: true,
    anonymizeEmails: true,
    anonymizeUUIDs: true,
    anonymizeMACs: true,
    anonymizeCreditCards: true,
    anonymizeSSNs: true,
    anonymizeFQDNs: true,
    internalDomainSuffixes: ['corp.internal', 'corp.local'],
    replacementDomainSuffix: 'example.internal',
};
