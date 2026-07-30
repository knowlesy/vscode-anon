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
    /**
     * Rewrite whole domains — internal FQDN suffixes to `replacementDomainSuffix`,
     * and unrecognised email domains to `example.com`. Off by default: the custom
     * keyword dictionary normally gives better, more traceable results.
     */
    totalDomainObfuscation: boolean;
    /** Keep role / shared mailbox local-parts (support, info, …) intact. */
    preserveRoleEmails: boolean;
    /** Local-parts treated as role / shared mailboxes rather than people. */
    roleEmailAccounts: string[];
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
    totalDomainObfuscation: false,
    preserveRoleEmails: true,
    roleEmailAccounts: [
        'abuse', 'admin', 'administrator', 'alerts', 'billing', 'contact', 'devops',
        'donotreply', 'do-not-reply', 'enquiries', 'help', 'helpdesk', 'hello', 'hr',
        'info', 'it', 'jobs', 'legal', 'mail', 'marketing', 'noc', 'noreply', 'no-reply',
        'notifications', 'office', 'orders', 'postmaster', 'press', 'root', 'sales',
        'security', 'service', 'support', 'sysadmin', 'team', 'webmaster',
    ],
    internalDomainSuffixes: ['corp.internal', 'corp.local'],
    replacementDomainSuffix: 'example.internal',
};
