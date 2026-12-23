import { isIPv6 } from 'net';
import { AnonymizerConfig, DEFAULT_CONFIG } from '../types';

/**
 * A name that holds a secret. More words can follow (`PASSWORD_PROD`, `SECRET_KEY_BASE`),
 * unless one of them says the value is only a setting (`TOKEN_URL`, `password_min_length`).
 */
const SECRET_NAME = (() => {
    const word = '(?:password|passwd|pwd|passphrase|secret|token|(?:api|access|secret|private|account)[_-]?key)';
    const setting =
        '(?:name|ids?|ur[il]|path|file|dir|count|len|length|limit|max|min|policy|type|ttl|expiry|expires|expiration' +
        '|age|ref|field|column|label|prompt|required|enabled|disabled|version|size|endpoint|issuer|algorithm|format' +
        '|rotation|days|hours|minutes|seconds|budget|usage|window|provider|status|scopes?)';
    return `${word}\\d{0,3}(?:[_-](?!${setting}(?![A-Za-z0-9]))[A-Za-z0-9]{1,30}){0,6}`;
})();

/** Keys that can be told by their shape. Formats are from the gitleaks rules and the providers' docs. */
const PROVIDER_KEYS = [
    /(?:sk|rk)_(?:test|live|prod)_[A-Za-z0-9]{10,}/, // Stripe
    /whsec_[A-Za-z0-9+/=]{20,}/, // Stripe webhook
    /(?:glpat|gloas|gldt|glrtr?|glcbt|glptt|glft|glimt|glagent|glsoat|glffct)-[\w-]{20,}(?:\.[0-9a-z]{2}\.?[0-9a-z]{7,})?/, // GitLab
    /GR1348941[\w-]{20,}/, // GitLab runner registration
    /AIza[\w-]{35}/, // Google API key
    /GOCSPX-[\w-]{20,}/, // Google OAuth client secret
    /SG\.[\w-]{16,}\.[\w-]{16,}/, // SendGrid
    /shp(?:at|ca|pa|ss)_[A-Fa-f0-9]{32}/, // Shopify
    /hf_[A-Za-z]{34}/, // Hugging Face
    /dapi[a-f0-9]{32}(?:-\d)?/, // Databricks
    /hv[bsr]\.[\w-]{24,}/, // HashiCorp Vault
    /[A-Za-z0-9]{14}\.atlasv1\.[\w=-]{60,}/, // Terraform Cloud
    /SK[a-fA-F0-9]{32}(?![A-Za-z0-9])/, // Twilio
    /[\w~.]{3}\dQ~[\w~.-]{31,34}/, // Azure client secret
].map((p) => new RegExp(`(?<![A-Za-z0-9])(?:${p.source})`, 'g'));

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
            /(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)([\s\S]*?)([ \t]*)(-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)/g,
            (_m, begin: string, body: string, indent: string, end: string) =>
                body.includes('\n')
                    ? `${begin}\n${indent}${REDACTED}\n${indent}${end}`
                    : `${begin}${REDACTED}${end}`,
        );

        // A key block whose END marker is missing (a truncated paste): redact the
        // base64 lines that follow BEGIN.
        out = out.replace(
            /(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----\r?\n[ \t]*)[A-Za-z0-9+/=]+[ \t]*(?:\r?\n[ \t]*[A-Za-z0-9+/=]+[ \t]*(?=\r?\n|$))*(?=\r?\n|$)/g,
            `$1${REDACTED}`,
        );

        // Any URI with `user:pass@`. Ordinary links have no such part, so they stay.
        out = out.replace(
            /\b[a-z][a-z0-9+.-]{0,20}:\/\/[^\s/@:"'<>`]*:[^\s/"'<>`]*@[^\s"'<>`)]*/gi,
            REDACTED,
        );

        // Data-store URIs are redacted outright, credentials or not.
        out = out.replace(
            /\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|rediss?|amqps?):\/\/[^\s"'<>`)]+/gi,
            REDACTED,
        );

        // JSON Web Tokens.
        out = out.replace(/(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g, REDACTED);

        // Cloud / provider key formats.
        out = out.replace(/(?<![A-Za-z0-9])A[KS]IA[0-9A-Z]{16}(?![A-Za-z0-9])/g, REDACTED); // AWS access key id
        out = out.replace(/(?<![A-Za-z0-9])(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}(?![A-Za-z0-9])/g, REDACTED); // GitHub PAT
        out = out.replace(/(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{22,}\b/g, REDACTED); // GitHub fine-grained PAT
        out = out.replace(/(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}\b/g, REDACTED); // Slack token
        out = out.replace(/(?<![A-Za-z0-9])sk-[A-Za-z0-9]{20,}\b/g, REDACTED); // Generic "sk-" style secret

        for (const pattern of PROVIDER_KEYS) out = out.replace(pattern, REDACTED);
        out = out.replace(/(?<![A-Za-z0-9])(bot)?\d{5,16}:A[\w-]{34}(?![\w-])/g, `$1${REDACTED}`); // Telegram bot

        // Bearer tokens: keep the scheme, redact the credential.
        out = out.replace(/\bBearer\s+[A-Za-z0-9\-._~+/]+=*/g, `Bearer ${REDACTED}`);

        // The scheme is case-insensitive. Any other casing needs a digit in the
        // token, so prose such as "the bearer of" is left alone.
        out = out.replace(/\b(bearer)\s+(?=[A-Za-z\-._~+/]*\d)[A-Za-z0-9\-._~+/]+=*/gi, `$1 ${REDACTED}`);
        out = out.replace(/(\bAuthorization["']?\s*[:=]\s*["']?Basic\s+)[A-Za-z0-9+/]+=*/gi, `$1${REDACTED}`);

        // XML: `<password>…</password>` and `<entry key="db.password">…</entry>`.
        out = out.replace(
            new RegExp(
                `(<(?:[\\w.:-]{0,60}${SECRET_NAME}(?:\\s[^<>]{0,300})?` +
                    `|[\\w.:-]{1,60}\\s[^<>]{0,300}?\\b(?:key|name)\\s*=\\s*["'][^"'<>]{0,80}${SECRET_NAME}["'][^<>]{0,300})>)` +
                    `(?!\\s*<\\/?\\w)(?:<!\\[CDATA\\[[^\\r\\n]{1,1000}?\\]\\]>|[^<]+)(?=<\\/)`,
                'gi',
            ),
            `$1${REDACTED}`,
        );

        // Assignment-style secrets: keep the key, redact the value. There is no
        // boundary before the key, so `DB_PASSWORD` and `dbPassword` match too. A
        // quoted value is redacted up to its closing quote. An unquoted one ends at
        // whitespace, `;`, or a comma that starts the next field. The name and the
        // value can also be separate fields: `name: DB_PASSWORD, value: …`.
        const key = `(${SECRET_NAME}\\\\?["']?\\s*[:=]\\s*` +
            `|\\b(?:key|name)["']?\\s*[:=]\\s*["']?[\\w.:/-]{0,60}?${SECRET_NAME}["']?[\\s,]+["']?value["']?\\s*[:=]\\s*)`;
        const quoted = /"(?:[^"\\\r\n]|\\.)+"|'(?:[^'\\\r\n]|\\.)+'/.source;
        const bare = /(\\?["']?)(?:[^\s"'<>,;\\]|\\(?!["'])|,(?=[^\s"'])(?![\w.-]+\s*[:=])){4,}/.source;
        out = out.replace(new RegExp(`${key}(?:(${quoted})|${bare})`, 'gi'), (_m, k: string, q?: string, open?: string) =>
            q ? `${k}${q[0]}${REDACTED}${q[0]}` : `${k}${open}${REDACTED}`,
        );

        // Generic high-entropy standalone strings (conservative: long + mixed).
        out = out.replace(/\b[A-Za-z0-9+/_-]{40,}={0,2}\b/g, (match) =>
            this.isHighEntropy(match) ? REDACTED : match,
        );

        return out;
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

        // IPv6 first, so an embedded IPv4 tail (`::ffff:192.0.2.1`) goes with it.
        // Match each whole run of hex and colons, then keep only real addresses:
        // times (`12:34:56`) and MACs are not valid IPv6.
        out = out.replace(
            /(?<![0-9A-Fa-f:])[0-9A-Fa-f:]*:[0-9A-Fa-f:]+(?:(?:\.\d{1,3}){3}(?!\d))?/g,
            (match, offset: number, str: string) => {
                const before = str[offset - 1] ?? '';
                const after = str.slice(offset + match.length, offset + match.length + 1);
                let head = '';
                let addr = match;
                if (/[A-Za-z0-9]/.test(before)) {
                    // `addr:fe80::1` is a label and an address; `std::dec` is neither.
                    if (!addr.startsWith(':')) return match;
                    head = ':';
                    addr = addr.slice(1);
                }
                const tail = /[^:]:$/.test(addr) ? ':' : '';
                if (tail) addr = addr.slice(0, -1);
                if (/[A-Za-z]/.test(after) || (addr.endsWith('::') && after === '-') || !isIPv6(addr)) return match;
                // Too short to be more than code such as the slice `xs[1::2]`.
                if (addr !== '::1' && addr.replace(/[^0-9A-Fa-f]/g, '').length < 4) return match;
                return head + this.surrogateIPv6(addr) + tail;
            },
        );

        // IPv4. Octets validated in the replacer; a CIDR suffix is left in place.
        out = out.replace(
            /(?<!\d)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?!\d)/g,
            (match, a, b, c, d) => {
                const octets = [a, b, c, d].map(Number);
                if (octets.some((o) => o > 255)) return match;
                return this.surrogateIPv4(`${a}.${b}.${c}.${d}`);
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
        // Starting only where a run of local-part characters starts keeps this linear
        // on long dotted or hyphenated lines.
        return text.replace(
            /(?<![\p{L}\p{N}._%+-])([._%+-]*)([\p{L}\p{N}][\p{L}\p{N}._%+-]*@[\p{L}\p{N}.-]+\.\p{L}{2,})(?![\p{L}\p{N}])/gu,
            (_m, lead: string, match: string) => {
                const cached = this.emailCache.get(match);
                if (cached) return lead + cached;
                const at = match.lastIndexOf('@');
                const local = match.slice(0, at);
                const domain = match.slice(at + 1);
                const surrogate = `${this.surrogateLocalPart(local)}@${this.surrogateEmailDomain(domain)}`;
                this.emailCache.set(match, surrogate);
                return lead + surrogate;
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
            /(?<![A-Za-z0-9])[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}(?![A-Za-z0-9])/g,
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
            /(?<![A-Za-z0-9])(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}(?![A-Za-z0-9])/g,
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
        // The usual card layouts first, tried at every position, so a neighbouring
        // expiry date, CVV or quantity can't be read as part of the number.
        const layouts = /(?<![A-Za-z0-9])(?=(\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}|\d{4}[ -]\d{6}[ -]\d{5}|\d{13,19})(?![A-Za-z0-9]))/g;
        let out = '';
        let from = 0;
        for (const m of text.matchAll(layouts)) {
            if (m.index < from) continue;
            const masked = this.maskCard(m[1]);
            if (masked === m[1]) continue;
            out += text.slice(from, m.index) + masked;
            from = m.index + m[1].length;
        }
        out += text.slice(from);
        // Then digits grouped any other way.
        return out.replace(/(?<![A-Za-z0-9])(?:\d[ -]?){13,19}\b/g, (match) => this.maskCard(match));
    }

    private maskCard(match: string): string {
        const digits = match.replace(/[ -]/g, '');
        if (digits.length < 13 || digits.length > 19) return match;
        // No card number starts with 0, but the surrogates emitted by the UUID
        // and MAC passes do, and some of them pass Luhn.
        if (digits.startsWith('0')) return match;
        // Repeated-digit runs pass Luhn trivially but are never real cards.
        if (/^(\d)\1*$/.test(digits)) return match;
        if (!this.passesLuhn(digits)) return match;
        // Mask everything but the final four digits, preserving separators.
        let seen = 0;
        const total = digits.length;
        return match.replace(/\d/g, (dch) => {
            seen++;
            return seen > total - 4 ? dch : 'X';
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
        return text.replace(/(?<![A-Za-z0-9])\d{3}-\d{2}-\d{4}(?![A-Za-z0-9])/g, '000-00-0000');
    }

    // ─── D. Internal FQDNs ────────────────────────────────────────────────────

    private replaceFQDNs(text: string): string {
        let out = text;
        for (const suffix of this.config.internalDomainSuffixes) {
            if (!suffix) continue;
            const escaped = suffix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            const re = new RegExp(`(?<=[A-Za-z0-9-])\\.${escaped}\\b`, 'gi');
            out = out.replace(re, () => `.${this.config.replacementDomainSuffix}`);
        }
        return out;
    }

    // ─── B. Custom dictionary / keyword mapping ───────────────────────────────

    private replaceKeywords(text: string): string {
        if (!this.compileKeywords()) return text;

        // Only replace within identifier-style tokens: whitespace-free runs that
        // contain at least one digit, underscore, or hyphen. This prevents keywords
        // like "CON" from matching inside natural language words ("config", "connect").
        // In a dotted name without any of those (`portal.contoso.com`), a keyword
        // has to be a whole label.
        const label = new RegExp(`(?<![A-Za-z])(?:${this.keywordRe!.source})(?![A-Za-z])`, 'gi');
        return text.replace(/[^\s"'`]+/g, (token) => {
            if (/[\d_-]/.test(token)) return this.applyKeywordMap(token);
            if (/[A-Za-z]\.[A-Za-z]/.test(token)) return token.replace(label, (m) => this.applyKeywordMap(m));
            return token;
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
