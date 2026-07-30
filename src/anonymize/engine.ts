import { AnonymizerConfig, DEFAULT_CONFIG } from '../types';

/**
 * The core obfuscation engine.
 *
 * A single `Anonymizer` instance represents one **tab session**: internal caches
 * guarantee Deterministic State Consistency, so an identical token encountered
 * twice in the same document always produces the identical surrogate.
 *
 * Surrogates are allocated **sequentially in order of first appearance**
 * (`10.0.0.1`, `10.0.0.2`, …) rather than hashed, so the output stays readable
 * and a reader can count distinct entities at a glance.
 *
 * Detectors run in a deliberate priority order (see {@link anonymize}) so that
 * high-level structures (secrets, emails) are consumed before lower-level
 * patterns (bare IPs, keywords) have a chance to partially match them.
 */
export class Anonymizer {
    private readonly config: AnonymizerConfig;

    // Per-session surrogate caches keyed by the original token.
    private readonly ipCache = new Map<string, string>();
    private readonly ip6Cache = new Map<string, string>();
    private readonly emailCache = new Map<string, string>();
    private readonly uuidCache = new Map<string, string>();
    private readonly macCache = new Map<string, string>();
    // Local-part → persona surrogate, so the same person keeps one identity
    // across every domain they appear under.
    private readonly personaCache = new Map<string, string>();

    // Sequential allocation counters, one per entity class.
    private personaCounter = 0;
    private ipCounter = 0;
    private ip6Counter = 0;
    private uuidCounter = 0;
    private macCounter = 0;

    // Lazily-compiled keyword matcher, shared by the keyword and email passes.
    private keywordRe?: RegExp;
    private keywordLookup?: Map<string, string>;

    constructor(config: Partial<AnonymizerConfig> = {}) {
        this.config = { ...DEFAULT_CONFIG, ...config };
    }

    /**
     * Anonymize a full document and return the sanitized text.
     * The original input is never mutated.
     */
    public anonymize(text: string): string {
        let out = text;

        if (this.config.redactSecrets) {
            out = this.redactSecrets(out);
        }
        if (this.config.anonymizeEmails) {
            out = this.replaceEmails(out);
        }
        if (this.config.anonymizeUUIDs) {
            out = this.replaceUUIDs(out);
        }
        if (this.config.anonymizeMACs) {
            out = this.replaceMACs(out);
        }
        if (this.config.anonymizeIPs) {
            out = this.replaceIPs(out);
        }
        if (this.config.anonymizeCreditCards) {
            out = this.replaceCreditCards(out);
        }
        if (this.config.anonymizeSSNs) {
            out = this.replaceSSNs(out);
        }
        if (this.config.totalDomainObfuscation) {
            out = this.replaceFQDNs(out);
        }
        // Keyword mapping runs last: it deliberately reaches *inside* identifiers,
        // so it must not clobber structured tokens handled above.
        out = this.replaceKeywords(out);

        return out;
    }

    // ─── A. High-entropy strings & secrets ────────────────────────────────────

    private redactSecrets(text: string): string {
        const REDACTED = '<redacted>';
        let out = text;

        // PEM / SSH private key blocks (multi-line). The BEGIN/END markers are
        // kept — they say *what* was removed without leaking any key material —
        // and only the body is replaced.
        out = out.replace(
            /(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)([\s\S]*?)([ \t]*)(-----END [A-Z0-9 ]*PRIVATE KEY-----)/g,
            (_m, begin: string, body: string, indent: string, end: string) =>
                body.includes('\n')
                    ? `${begin}\n${indent}${REDACTED}\n${indent}${end}`
                    : `${begin}${REDACTED}${end}`,
        );

        // Connection URIs carrying embedded credentials.
        out = out.replace(
            /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|redis|amqps?|https?):\/\/[^\s"'<>`)]+/gi,
            (match) => (this.looksLikeCredentialUri(match) ? REDACTED : match),
        );

        // JSON Web Tokens.
        out = out.replace(/\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, REDACTED);

        // Cloud / provider key formats.
        out = out.replace(/\bAKIA[0-9A-Z]{16}\b/g, REDACTED); // AWS access key id
        out = out.replace(/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b/g, REDACTED); // GitHub PAT
        out = out.replace(/\bgithub_pat_[A-Za-z0-9_]{22,}\b/g, REDACTED); // GitHub fine-grained PAT
        out = out.replace(/\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, REDACTED); // Slack token
        out = out.replace(/\bsk-[A-Za-z0-9]{20,}\b/g, REDACTED); // Generic "sk-" style secret

        // Bearer tokens: keep the scheme, redact the credential.
        out = out.replace(/\bBearer\s+[A-Za-z0-9\-._~+/]+=*/g, `Bearer ${REDACTED}`);

        // Assignment-style secrets: keep the key, redact the value.
        out = out.replace(
            /\b(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|token)(["']?\s*[:=]\s*["']?)([^\s"'<>,;]{4,})/gi,
            (_m, key: string, sep: string, _value: string) => `${key}${sep}${REDACTED}`,
        );

        // Generic high-entropy standalone strings (conservative: long + mixed).
        out = out.replace(/\b[A-Za-z0-9+/_-]{40,}={0,2}\b/g, (match) =>
            this.isHighEntropy(match) ? REDACTED : match,
        );

        return out;
    }

    private looksLikeCredentialUri(uri: string): boolean {
        // Redact data-store URIs outright; only redact http(s) when they embed
        // `user:pass@` credentials to avoid nuking ordinary documentation links.
        if (/^https?:\/\//i.test(uri)) {
            return /^https?:\/\/[^/@\s]+:[^/@\s]+@/i.test(uri);
        }
        return true;
    }

    private isHighEntropy(token: string): boolean {
        const hasLower = /[a-z]/.test(token);
        const hasUpper = /[A-Z]/.test(token);
        const hasDigit = /[0-9]/.test(token);
        // Require a genuine mix so we don't flag long words or hex-only hashes.
        return [hasLower, hasUpper, hasDigit].filter(Boolean).length >= 2;
    }

    // ─── C. Deterministic IP & subnet mapping ─────────────────────────────────

    private replaceIPs(text: string): string {
        let out = text;

        // IPv4 (optionally with a CIDR suffix). Octets validated in the replacer.
        out = out.replace(
            /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/\d{1,2})?\b/g,
            (match, a, b, c, d, cidr) => {
                const octets = [a, b, c, d].map(Number);
                if (octets.some((o) => o > 255)) return match;
                return this.surrogateIPv4(`${a}.${b}.${c}.${d}`) + (cidr || '');
            },
        );

        // IPv6 (full/compressed) with optional CIDR suffix.
        out = out.replace(
            /\b(?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{1,4})*(?:\/\d{1,3})?\b/g,
            (match) => {
                if (!match.includes(':') || !/[0-9A-Fa-f]/.test(match)) return match;
                // A bare six-group, two-hex-per-group token is a MAC address
                // (including our own surrogate MACs) — leave it to the MAC pass.
                if (/^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/.test(match)) return match;
                const [addr, cidr] = match.split('/');
                if (addr.split(':').filter(Boolean).length < 2) return match;
                return this.surrogateIPv6(addr) + (cidr ? `/${cidr}` : '');
            },
        );

        return out;
    }

    private surrogateIPv4(ip: string): string {
        const cached = this.ipCache.get(ip);
        if (cached) return cached;
        // Allocate sequentially inside the 10.0.0.0/8 RFC 1918 block, starting at
        // 10.0.0.1, so the Nth distinct address in the document is easy to follow.
        const n = ++this.ipCounter;
        const surrogate = `10.${(n >> 16) & 0xff}.${(n >> 8) & 0xff}.${n & 0xff}`;
        this.ipCache.set(ip, surrogate);
        return surrogate;
    }

    private surrogateIPv6(ip: string): string {
        const cached = this.ip6Cache.get(ip);
        if (cached) return cached;
        // Sequential allocation inside the fd00::/8 unique-local range.
        const surrogate = `fd00::${(++this.ip6Counter).toString(16)}`;
        this.ip6Cache.set(ip, surrogate);
        return surrogate;
    }

    // ─── D. Emails ────────────────────────────────────────────────────────────

    private replaceEmails(text: string): string {
        return text.replace(
            /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
            (match) => {
                const cached = this.emailCache.get(match);
                if (cached) return cached;
                const at = match.lastIndexOf('@');
                const local = match.slice(0, at);
                const domain = match.slice(at + 1);
                const surrogate = `${this.surrogateLocalPart(local)}@${this.surrogateEmailDomain(domain)}`;
                this.emailCache.set(match, surrogate);
                return surrogate;
            },
        );
    }

    /**
     * Rewrite the domain of an email address using the same rules that apply to
     * the rest of the document: the custom keyword dictionary first (so
     * `contoso.com` → `testltd.com`), then — only under
     * `totalDomainObfuscation` — the internal-FQDN suffix mapping and an
     * `example.com` fallback. With the gate off, an unmapped domain is left
     * alone so the reader can still tell one organisation from another.
     */
    private surrogateEmailDomain(domain: string): string {
        const mapped = this.applyKeywordMap(domain);
        if (mapped !== domain) return mapped;

        if (this.config.totalDomainObfuscation) {
            // A bare suffix (`user@corp.internal`) has no host label for the
            // document-wide FQDN pass to match, so handle it directly.
            for (const suffix of this.config.internalDomainSuffixes) {
                if (suffix && domain.toLowerCase() === suffix.toLowerCase()) {
                    return this.config.replacementDomainSuffix;
                }
            }
            const viaSuffix = this.replaceFQDNs(domain);
            if (viaSuffix !== domain) return viaSuffix;
            return 'example.com';
        }
        return domain;
    }

    /**
     * Rewrite the local-part of an email address.
     *
     * Role / shared mailboxes (`support`, `info`, …) carry no personal data, so
     * they survive intact — `support@contoso.com` → `support@testltd.com`.
     * Everything else is treated as a person and replaced by a numbered persona
     * that preserves the original shape: `john.doe` → `user.name1`,
     * `jdoe` → `user1`. The same local-part always yields the same persona.
     */
    private surrogateLocalPart(local: string): string {
        if (this.config.preserveRoleEmails && this.isRoleAccount(local)) return local;

        const key = local.toLowerCase();
        const cached = this.personaCache.get(key);
        if (cached) return cached;

        const sep = /[._+-]/.exec(local)?.[0];
        const persona = sep ? `user${sep}name${++this.personaCounter}` : `user${++this.personaCounter}`;
        const result = local === local.toUpperCase() && /[A-Z]/.test(local)
            ? persona.toUpperCase()
            : persona;
        this.personaCache.set(key, result);
        return result;
    }

    private isRoleAccount(local: string): boolean {
        const normalized = local.toLowerCase();
        return this.config.roleEmailAccounts.some((role) => role.toLowerCase() === normalized);
    }

    // ─── D. UUIDs / GUIDs ─────────────────────────────────────────────────────

    private replaceUUIDs(text: string): string {
        return text.replace(
            /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/g,
            (match) => {
                const cached = this.uuidCache.get(match);
                if (cached) return cached;
                // Sequential: 00000000-0000-0000-0000-000000000001, …
                const hex = (++this.uuidCounter).toString(16).padStart(32, '0');
                const surrogate = [
                    hex.slice(0, 8),
                    hex.slice(8, 12),
                    hex.slice(12, 16),
                    hex.slice(16, 20),
                    hex.slice(20, 32),
                ].join('-');
                // Preserve original casing (upper vs lower).
                const result = match === match.toUpperCase() ? surrogate.toUpperCase() : surrogate;
                this.uuidCache.set(match, result);
                return result;
            },
        );
    }

    // ─── D. MAC addresses ─────────────────────────────────────────────────────

    private replaceMACs(text: string): string {
        return text.replace(
            /\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b/g,
            (match) => {
                const cached = this.macCache.get(match);
                if (cached) return cached;
                const sep = match.includes('-') ? '-' : ':';
                // Sequential from 00:00:00:00:00:00 — the Nth distinct device in
                // the document gets the Nth address, and repeats reuse theirs.
                const n = this.macCounter++;
                const octets = [40, 32, 24, 16, 8, 0].map((shift) =>
                    (Math.floor(n / 2 ** shift) % 256).toString(16).padStart(2, '0'),
                );
                let surrogate = octets.join(sep);
                if (match === match.toUpperCase()) surrogate = surrogate.toUpperCase();
                this.macCache.set(match, surrogate);
                return surrogate;
            },
        );
    }

    // ─── D. Credit cards ──────────────────────────────────────────────────────

    private replaceCreditCards(text: string): string {
        return text.replace(/\b(?:\d[ -]?){13,19}\b/g, (match) => {
            const digits = match.replace(/[ -]/g, '');
            if (digits.length < 13 || digits.length > 19) return match;
            // Repeated-digit runs (notably the all-zero surrogates emitted by the
            // UUID and MAC passes) pass Luhn trivially but are never real cards.
            if (/^(\d)\1*$/.test(digits)) return match;
            if (!this.passesLuhn(digits)) return match;
            // Mask everything but the final four digits, preserving separators.
            let seen = 0;
            const total = digits.length;
            return match.replace(/\d/g, (dch) => {
                seen++;
                return seen > total - 4 ? dch : 'X';
            });
        });
    }

    private passesLuhn(digits: string): boolean {
        let sum = 0;
        let dbl = false;
        for (let i = digits.length - 1; i >= 0; i--) {
            let n = digits.charCodeAt(i) - 48;
            if (dbl) {
                n *= 2;
                if (n > 9) n -= 9;
            }
            sum += n;
            dbl = !dbl;
        }
        return sum % 10 === 0;
    }

    // ─── D. US Social Security Numbers ────────────────────────────────────────

    private replaceSSNs(text: string): string {
        return text.replace(/\b\d{3}-\d{2}-\d{4}\b/g, '000-00-0000');
    }

    // ─── D. Internal FQDNs ────────────────────────────────────────────────────

    private replaceFQDNs(text: string): string {
        let out = text;
        for (const suffix of this.config.internalDomainSuffixes) {
            if (!suffix) continue;
            const escaped = suffix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const re = new RegExp(`\\b([A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*)\\.${escaped}\\b`, 'gi');
            out = out.replace(re, (_m, host: string) => `${host}.${this.config.replacementDomainSuffix}`);
        }
        return out;
    }

    // ─── B. Custom dictionary / keyword mapping ───────────────────────────────

    private replaceKeywords(text: string): string {
        if (!this.compileKeywords()) return text;

        // Only replace within identifier-style tokens: whitespace-free runs that
        // contain at least one digit, underscore, or hyphen. This prevents keywords
        // like "CON" from matching inside natural language words ("config", "connect").
        return text.replace(/[^\s"'`]+/g, (token) => {
            if (!/[\d_-]/.test(token)) return token;
            return this.applyKeywordMap(token);
        });
    }

    /**
     * Apply the keyword dictionary to an arbitrary string, without the
     * identifier-token gating used by the document-wide pass. Used for email
     * domains, where the whole token is already known to be sensitive.
     */
    private applyKeywordMap(value: string): string {
        if (!this.compileKeywords()) return value;
        return value.replace(this.keywordRe!, (match) => {
            const target = this.keywordLookup!.get(match.toLowerCase());
            if (target === undefined) return match;
            return this.applyCasePattern(match, target);
        });
    }

    /** Build (once) the keyword matcher; returns false when no keywords are configured. */
    private compileKeywords(): boolean {
        if (this.keywordRe) return true;

        const keys = Object.keys(this.config.customKeywords);
        if (keys.length === 0) return false;

        // Longest keys first so overlapping keys resolve greedily.
        const sorted = [...keys].sort((a, b) => b.length - a.length);
        const escaped = sorted.map((k) => k.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
        this.keywordRe = new RegExp(escaped.join('|'), 'gi');

        this.keywordLookup = new Map<string, string>();
        for (const k of keys) this.keywordLookup.set(k.toLowerCase(), this.config.customKeywords[k]);
        return true;
    }

    /**
     * Project the casing of `source` onto `target`, character by character,
     * so `CON` → `abc` yields `ABC` and `con` → `abc` yields `abc`.
     */
    private applyCasePattern(source: string, target: string): string {
        let out = '';
        for (let i = 0; i < target.length; i++) {
            const ref = source[Math.min(i, source.length - 1)] ?? '';
            const ch = target[i];
            out += /[A-Z]/.test(ref) ? ch.toUpperCase() : /[a-z]/.test(ref) ? ch.toLowerCase() : ch;
        }
        return out;
    }
}

/**
 * Convenience wrapper: anonymize `text` with a one-shot session.
 */
export function anonymizeText(text: string, config: Partial<AnonymizerConfig> = {}): string {
    return new Anonymizer(config).anonymize(text);
}
