import { describe, it, expect } from 'vitest';
import { Anonymizer, anonymizeText } from '../../anonymize/engine';

// ─── Deterministic consistency ─────────────────────────────────────────────

describe('deterministic consistency', () => {
    it('maps the same IP to the same surrogate within a session', () => {
        const a = new Anonymizer();
        const out = a.anonymize('a=192.167.2.1 b=192.167.2.1 c=10.9.9.9');
        const matches = out.match(/10\.\d+\.\d+\.\d+/g)!;
        // The two identical inputs must produce identical surrogates.
        expect(matches[0]).toBe(matches[1]);
        // A different input must (extremely likely) differ.
        expect(matches[0]).not.toBe(matches[2]);
    });

    it('produces identical output for identical input across sessions', () => {
        const text = 'ip 8.8.8.8 mail a@b.com';
        expect(anonymizeText(text)).toBe(anonymizeText(text));
    });

    it('never mutates the original string', () => {
        const original = 'token AKIAIOSFODNN7EXAMPLE';
        const copy = original.slice();
        anonymizeText(original);
        expect(original).toBe(copy);
    });
});

// ─── A. Secrets & high-entropy ─────────────────────────────────────────────

describe('secret redaction', () => {
    it('redacts AWS access keys and GitHub PATs', () => {
        const out = anonymizeText('AKIAIOSFODNN7EXAMPLE and ghp_' + 'a'.repeat(36));
        expect(out).toContain('<redacted>');
        expect(out).not.toContain('AKIAIOSFODNN7EXAMPLE');
        expect(out).not.toContain('ghp_');
    });

    it('redacts JWTs', () => {
        const jwt = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
        expect(anonymizeText(jwt)).toBe('<redacted>');
    });

    it('redacts PEM private key blocks', () => {
        const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJB\nabc123\n-----END RSA PRIVATE KEY-----';
        expect(anonymizeText(pem)).toBe('<redacted>');
    });

    it('redacts credential database URIs', () => {
        const out = anonymizeText('mongodb+srv://user:pass@cluster0.example.net/db');
        expect(out).toBe('<redacted>');
    });

    it('keeps the key but redacts the value in assignments', () => {
        const out = anonymizeText('password = "hunter2secret"');
        expect(out).toContain('password');
        expect(out).toContain('<redacted>');
        expect(out).not.toContain('hunter2secret');
    });

    it('keeps the Bearer scheme but redacts the token', () => {
        const out = anonymizeText('Authorization: Bearer abc123DEF456ghi789');
        expect(out).toContain('Bearer <redacted>');
        expect(out).not.toContain('abc123DEF456ghi789');
    });

    it('does not redact ordinary http documentation links', () => {
        const url = 'https://github.com/knowlesy/tab-anonymizer';
        expect(anonymizeText(url)).toContain('github.com');
    });

    it('can be disabled', () => {
        const out = anonymizeText('AKIAIOSFODNN7EXAMPLE', { redactSecrets: false });
        expect(out).toContain('AKIAIOSFODNN7EXAMPLE');
    });
});

// ─── C. IP & subnet mapping ────────────────────────────────────────────────

describe('IP anonymization', () => {
    it('maps IPv4 into the 10.0.0.0/8 block', () => {
        const out = anonymizeText('addr 192.167.2.1');
        expect(out).toMatch(/addr 10\.\d{1,3}\.\d{1,3}\.\d{1,3}/);
        expect(out).not.toContain('192.167.2.1');
    });

    it('preserves CIDR suffixes', () => {
        const out = anonymizeText('subnet 172.16.0.0/12');
        expect(out).toMatch(/10\.\d+\.\d+\.\d+\/12/);
    });

    it('leaves invalid octets untouched', () => {
        const out = anonymizeText('version 999.999.999.999');
        expect(out).toContain('999.999.999.999');
    });

    it('maps IPv6 into the fd00::/8 range', () => {
        const out = anonymizeText('addr 2001:db8::1');
        expect(out).toContain('fd00:');
        expect(out).not.toContain('2001:db8::1');
    });

    it('can be disabled', () => {
        const out = anonymizeText('8.8.8.8', { anonymizeIPs: false });
        expect(out).toBe('8.8.8.8');
    });
});

// ─── D. Emails ─────────────────────────────────────────────────────────────

describe('email anonymization', () => {
    it('replaces emails with salted example.com handles', () => {
        const out = anonymizeText('john.doe@company.com');
        expect(out).toMatch(/^user_[0-9a-f]{4}@example\.com$/);
    });

    it('is consistent for the same address', () => {
        const out = anonymizeText('x@y.com and x@y.com');
        const [a, b] = out.match(/user_[0-9a-f]{4}@example\.com/g)!;
        expect(a).toBe(b);
    });
});

// ─── D. UUIDs ──────────────────────────────────────────────────────────────

describe('UUID anonymization', () => {
    it('preserves the hyphenated format', () => {
        const out = anonymizeText('id 550e8400-e29b-41d4-a716-446655440000');
        expect(out).toMatch(/id [0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/);
        expect(out).not.toContain('550e8400-e29b-41d4-a716-446655440000');
    });

    it('preserves uppercase casing', () => {
        const out = anonymizeText('550E8400-E29B-41D4-A716-446655440000');
        expect(out).toBe(out.toUpperCase());
    });
});

// ─── D. MAC addresses ──────────────────────────────────────────────────────

describe('MAC anonymization', () => {
    it('maps to the documentation MAC prefix and preserves the separator', () => {
        expect(anonymizeText('3c:22:fb:aa:bb:cc')).toMatch(/^00:00:5e:00:53:[0-9a-f]{2}$/);
        expect(anonymizeText('3C-22-FB-AA-BB-CC')).toMatch(/^00-00-5E-00-53-[0-9A-F]{2}$/);
    });
});

// ─── D. Credit cards & SSNs ────────────────────────────────────────────────

describe('credit card & SSN masking', () => {
    it('masks a Luhn-valid card but keeps the last four digits', () => {
        const out = anonymizeText('card 4111 1111 1111 1111');
        expect(out).toContain('1111');
        expect(out).toMatch(/X{4} X{4} X{4} 1111/);
    });

    it('ignores non-Luhn digit runs', () => {
        const out = anonymizeText('4111 1111 1111 1112');
        expect(out).toContain('4111 1111 1111 1112');
    });

    it('masks SSNs with a placeholder', () => {
        expect(anonymizeText('ssn 123-45-6789')).toBe('ssn 000-00-0000');
    });
});

// ─── D. FQDNs ──────────────────────────────────────────────────────────────

describe('FQDN anonymization', () => {
    it('rewrites internal domain suffixes preserving the host', () => {
        const out = anonymizeText('host db01.corp.internal');
        expect(out).toBe('host db01.example.internal');
    });
});

// ─── B. Custom keyword dictionary ──────────────────────────────────────────

describe('custom keyword mapping', () => {
    const config = { customKeywords: { CON: 'ABC', BEE: 'DEF' } };

    it('replaces embedded occurrences preserving lowercase', () => {
        expect(anonymizeText('ew1condc01', config)).toBe('ew1abcdc01');
    });

    it('replaces embedded occurrences preserving uppercase', () => {
        expect(anonymizeText('BEE_machine01', config)).toBe('DEF_machine01');
    });

    it('handles mixed casing per character within an identifier', () => {
        expect(anonymizeText('Con_01', config)).toBe('Abc_01');
    });

    it('does not replace inside plain alphabetic words', () => {
        expect(anonymizeText('config configure', config)).toBe('config configure');
    });

    it('is a no-op when no keywords are configured', () => {
        expect(anonymizeText('ew1condc01')).toBe('ew1condc01');
    });
});
