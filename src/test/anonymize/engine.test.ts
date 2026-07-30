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

    it('redacts the body of PEM private key blocks but keeps the markers', () => {
        const pem = '-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJB\nabc123\n-----END RSA PRIVATE KEY-----';
        expect(anonymizeText(pem)).toBe(
            '-----BEGIN RSA PRIVATE KEY-----\n<redacted>\n-----END RSA PRIVATE KEY-----',
        );
    });

    it('preserves the indentation of an embedded key block', () => {
        const pem = 'key: |\n    -----BEGIN RSA PRIVATE KEY-----\n    MIIBOgIBAAJB\n    -----END RSA PRIVATE KEY-----';
        expect(anonymizeText(pem)).toBe(
            'key: |\n    -----BEGIN RSA PRIVATE KEY-----\n    <redacted>\n    -----END RSA PRIVATE KEY-----',
        );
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
    it('allocates IPv4 surrogates sequentially from 10.0.0.1', () => {
        expect(anonymizeText('addr 192.167.2.1')).toBe('addr 10.0.0.1');
        expect(anonymizeText('a 192.167.2.1 b 8.8.8.8 c 192.167.2.1')).toBe(
            'a 10.0.0.1 b 10.0.0.2 c 10.0.0.1',
        );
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
        expect(out).toBe('addr fd00::1');
        expect(out).not.toContain('2001:db8::1');
    });

    it('can be disabled', () => {
        const out = anonymizeText('8.8.8.8', { anonymizeIPs: false });
        expect(out).toBe('8.8.8.8');
    });
});

// ─── D. Emails ─────────────────────────────────────────────────────────────

describe('email anonymization', () => {
    const keywords = { contoso: 'testltd' };

    it('replaces personal addresses with a numbered persona', () => {
        const out = anonymizeText('john.doe@contoso.com', { customKeywords: keywords });
        expect(out).toBe('user.name1@testltd.com');
    });

    it('keeps role mailboxes intact', () => {
        const out = anonymizeText('support@contoso.com', { customKeywords: keywords });
        expect(out).toBe('support@testltd.com');
    });

    it('numbers distinct people and reuses the same persona per person', () => {
        const out = anonymizeText(
            'john.doe@contoso.com jane.roe@contoso.com john.doe@contoso.com',
            { customKeywords: keywords },
        );
        expect(out).toBe('user.name1@testltd.com user.name2@testltd.com user.name1@testltd.com');
    });

    it('keeps one persona for a person across domains', () => {
        const out = anonymizeText('john.doe@contoso.com john.doe@other.com', {
            customKeywords: keywords,
        });
        expect(out).toBe('user.name1@testltd.com user.name1@other.com');
    });

    it('preserves the local-part separator', () => {
        expect(anonymizeText('john_doe@contoso.com', { customKeywords: keywords }))
            .toBe('user_name1@testltd.com');
        expect(anonymizeText('john-doe@contoso.com', { customKeywords: keywords }))
            .toBe('user-name1@testltd.com');
    });

    it('collapses single-token local-parts to a numbered user', () => {
        expect(anonymizeText('jdoe@contoso.com', { customKeywords: keywords }))
            .toBe('user1@testltd.com');
    });

    it('preserves upper-case local-parts', () => {
        expect(anonymizeText('JOHN.DOE@contoso.com', { customKeywords: keywords }))
            .toBe('USER.NAME1@testltd.com');
    });

    it('leaves unmapped domains intact by default', () => {
        expect(anonymizeText('john.doe@company.com')).toBe('user.name1@company.com');
    });

    it('falls back to example.com under totalDomainObfuscation', () => {
        expect(anonymizeText('john.doe@company.com', { totalDomainObfuscation: true }))
            .toBe('user.name1@example.com');
    });

    it('rewrites internal domain suffixes under totalDomainObfuscation', () => {
        const opts = { totalDomainObfuscation: true };
        expect(anonymizeText('john.doe@corp.internal', opts)).toBe('user.name1@example.internal');
        expect(anonymizeText('john.doe@mail.corp.internal', opts)).toBe(
            'user.name1@mail.example.internal',
        );
    });

    it('can disable role-mailbox preservation', () => {
        const out = anonymizeText('support@contoso.com', {
            customKeywords: keywords,
            preserveRoleEmails: false,
        });
        expect(out).toBe('user1@testltd.com');
    });

    it('is consistent for the same address', () => {
        const out = anonymizeText('x@y.com and x@y.com');
        expect(out).toBe('user1@y.com and user1@y.com');
    });
});

// ─── D. UUIDs ──────────────────────────────────────────────────────────────

describe('UUID anonymization', () => {
    it('allocates sequentially and preserves the hyphenated format', () => {
        expect(anonymizeText('id 550e8400-e29b-41d4-a716-446655440000')).toBe(
            'id 00000000-0000-0000-0000-000000000001',
        );
    });

    it('reuses one surrogate per distinct id', () => {
        const out = anonymizeText(
            '550e8400-e29b-41d4-a716-446655440000 6ba7b810-9dad-11d1-80b4-00c04fd430c8 550e8400-e29b-41d4-a716-446655440000',
        );
        expect(out).toBe(
            '00000000-0000-0000-0000-000000000001 00000000-0000-0000-0000-000000000002 00000000-0000-0000-0000-000000000001',
        );
    });

    it('preserves uppercase casing', () => {
        const out = anonymizeText('550E8400-E29B-41D4-A716-446655440000');
        expect(out).toBe(out.toUpperCase());
    });
});

// ─── D. MAC addresses ──────────────────────────────────────────────────────

describe('MAC anonymization', () => {
    it('starts at 00:00:00:00:00:00 and preserves the separator', () => {
        expect(anonymizeText('3c:22:fb:aa:bb:cc')).toBe('00:00:00:00:00:00');
        expect(anonymizeText('3C-22-FB-AA-BB-CC')).toBe('00-00-00-00-00-00');
    });

    it('increments per distinct device and reuses one surrogate per device', () => {
        const out = anonymizeText('3c:22:fb:aa:bb:cc de:ad:be:ef:00:01 3c:22:fb:aa:bb:cc');
        expect(out).toBe('00:00:00:00:00:00 00:00:00:00:00:01 00:00:00:00:00:00');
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

describe('domain handling', () => {
    it('leaves internal FQDNs alone by default', () => {
        expect(anonymizeText('host db01.corp.internal')).toBe('host db01.corp.internal');
    });

    it('prefers the keyword dictionary over wholesale domain rewriting', () => {
        const out = anonymizeText('host db01.corp.internal', { customKeywords: { corp: 'acme' } });
        expect(out).toBe('host db01.acme.internal');
    });

    it('rewrites internal suffixes under totalDomainObfuscation', () => {
        const out = anonymizeText('host db01.corp.internal', { totalDomainObfuscation: true });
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
