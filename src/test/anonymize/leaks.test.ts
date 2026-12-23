import { describe, it, expect } from 'vitest';
import { anonymizeText } from '../../anonymize/engine';

// Every password, token and key in this file is made up for the test.

const R = '<redacted>';

describe('assignment-style secrets', () => {
    it.each([
        ['DB_PASSWORD=Sunny-Fake-1', `DB_PASSWORD=${R}`],
        ['MYSQL_ROOT_PASSWORD: Sunny-Fake-1', `MYSQL_ROOT_PASSWORD: ${R}`],
        ['dbPassword: "Sunny-Fake-1"', `dbPassword: "${R}"`],
        ['API_TOKEN=fake1234', `API_TOKEN=${R}`],
        ['SECRET_KEY=fake1234', `SECRET_KEY=${R}`],
        ['aws_secret_access_key = FakeFakeFake/Fake+Fake', `aws_secret_access_key = ${R}`],
        ['AccountName=shop;AccountKey=fake1234==;Suffix=x', `AccountName=shop;AccountKey=${R};Suffix=x`],
    ])('redacts prefixed key names: %s', (input, expected) => {
        expect(anonymizeText(input)).toBe(expected);
    });

    it.each([
        ['password: "correct horse battery"', `password: "${R}"`],
        ['password: "ab,cd;ef\'gh<ij>"', `password: "${R}"`],
        ["password = 'say \"hi\" now'", `password = '${R}'`],
        ['"password": "with \\"escaped\\" quote"', `"password": "${R}"`],
        ['password: "abc"', `password: "${R}"`],
        ['password=ab12,cd34', `password=${R}`],
        ['{\\"password\\":\\"fake1234\\",\\"user\\":\\"bob\\"}', `{\\"password\\":\\"${R}\\",\\"user\\":\\"bob\\"}`],
    ])('redacts the whole value: %s', (input, expected) => {
        expect(anonymizeText(input)).toBe(expected);
    });

    it('stops at the next field', () => {
        expect(anonymizeText('password=fake1234,user=bob')).toBe(`password=${R},user=bob`);
        expect(anonymizeText('password=fake1234, user=bob')).toBe(`password=${R}, user=bob`);
        expect(anonymizeText('Password=fake1234;Database=shop')).toBe(`Password=${R};Database=shop`);
    });

    it('leaves empty values and prose alone', () => {
        expect(anonymizeText('password: ""')).toBe('password: ""');
        expect(anonymizeText('reset the password or token')).toBe('reset the password or token');
    });
});

describe('names that go on after the keyword', () => {
    it.each([
        ['PASSWORD_PROD=fake1234', `PASSWORD_PROD=${R}`],
        ['token-staging: fake1234', `token-staging: ${R}`],
        ['SECRET_KEY_BASE="fake 1234"', `SECRET_KEY_BASE="${R}"`],
        ['"api_key_eu_west": "fake1234"', `"api_key_eu_west": "${R}"`],
        ['PASSWORD2=fake1234', `PASSWORD2=${R}`],
        ['passphrase: fake1234', `passphrase: ${R}`],
    ])('redacts %s', (input, expected) => {
        expect(anonymizeText(input)).toBe(expected);
    });

    it.each([
        'token_count: 5000', 'PASSWORD_MIN_LENGTH=1200', 'TOKEN_URL=https://host.test/a', 'secret_name: my-app-tls',
        'password_policy = strict', 'token_type: Bearer', 'token_budget: 20000', 'access_key_id_column: user_ref',
        'password_file_prod=/run/x', 'tokens_per_minute: 5000',
    ])('leaves settings about a secret alone: %s', (input) => {
        expect(anonymizeText(input)).toBe(input);
    });
});

describe('XML and name/value pairs', () => {
    it.each([
        ['<password>fake1234</password>', `<password>${R}</password>`],
        ['<db:adminPassword enc="n">fake > 1234</db:adminPassword>', `<db:adminPassword enc="n">${R}</db:adminPassword>`],
        ['<token><![CDATA[fake<1234]]></token>', `<token>${R}</token>`],
        ['<entry key="db.password">fake1234</entry>', `<entry key="db.password">${R}</entry>`],
        ['<add key="DbPassword" value="fake1234" />', `<add key="DbPassword" value="${R}" />`],
        ['- name: DB_PASSWORD\n  value: fake1234', `- name: DB_PASSWORD\n  value: ${R}`],
        ['{"name": "API_TOKEN_EU", "value": "fake1234"}', `{"name": "API_TOKEN_EU", "value": "${R}"}`],
    ])('redacts %s', (input, expected) => {
        expect(anonymizeText(input)).toBe(expected);
    });

    it.each([
        '<passwordPolicy>strict</passwordPolicy>', '<token>\n  <type>x</type>\n</token>', '<label>Password</label>',
        '<add key="TokenCount" value="5000" />', '- name: DB_PASSWORD\n  valueFrom: vault', '- name: DB_HOST\n  value: main',
    ])('leaves %s alone', (input) => {
        expect(anonymizeText(input)).toBe(input);
    });
});

describe('provider key formats', () => {
    // Built from parts, so that secret scanners don't take them for real keys.
    const fill = (length: number, from = 'aB3dE5gH7jK9mN2pQ4') =>
        Array.from({ length }, (_, i) => from[(i * 7 + 3) % from.length]).join('');
    const hex = (length: number) => fill(length, '0a1b2c3d4e5f6789');
    const key = (...parts: string[]) => parts.join('');

    it.each([
        ['Stripe secret', key('sk', '_live_', fill(24))],
        ['Stripe restricted', key('rk', '_test_', fill(24))],
        ['Stripe webhook', key('whsec', '_', fill(32))],
        ['GitLab personal', key('glpat', '-', fill(20))],
        ['GitLab routable', key('glpat', '-', fill(27), '.01.0a1b2c3d4')],
        ['GitLab runner', key('glrt', '-t1_', fill(20))],
        ['GitLab registration', key('GR1348941', fill(20))],
        ['Google API', key('AIza', fill(35))],
        ['Google OAuth', key('GOCSPX', '-', fill(28))],
        ['SendGrid', key('SG', '.', fill(22), '.', fill(43))],
        ['Shopify', key('shpat', '_', hex(32))],
        ['Hugging Face', key('hf', '_', fill(34, 'abcdefghijkmnop'))],
        ['Databricks', key('dapi', hex(32))],
        ['Vault', key('hvs', '.', fill(30))],
        ['Terraform Cloud', key(fill(14), '.atlasv1.', fill(64))],
        ['Twilio', key('SK', hex(32))],
        ['Azure client secret', key('abc8', 'Q~', fill(33))],
        ['Telegram bot', key('918273645', ':AA', fill(33))],
    ])('redacts a %s key', (_name, secret) => {
        expect(anonymizeText(`use ${secret} here`)).toBe(`use ${R} here`);
        expect(anonymizeText(`x_${secret}, y`)).toBe(`x_${R}, y`);
    });

    it('redacts a Telegram key in a URL', () => {
        expect(anonymizeText(key('https://api.telegram.org/bot918273645', ':AA', fill(33), '/getMe'))).toBe(
            `https://api.telegram.org/bot${R}/getMe`,
        );
    });

    it.each([
        'glorious-new-feature-branch-name', 'sk_buff', 'sk_live_mode', 'task-force-one', 'SKIP', 'SG.example.com',
        'hf_hub_download', '12:34:56', 'npm_config_registry',
    ])('leaves %s alone', (input) => {
        expect(anonymizeText(input)).toBe(input);
    });
});

describe('credentials in URIs and headers', () => {
    it.each([
        'rediss://:fake1234@cache:6380/0',
        'ftp://bob:fake1234@files.test/x',
        'sqlserver://sa:fake1234@db:1433',
        'https://:fake1234@host.test/',
        'https://bob:fa)ke@1234@host.test/',
    ])('redacts %s', (uri) => {
        expect(anonymizeText(uri)).toBe(R);
    });

    it('keeps URIs without credentials', () => {
        for (const uri of ['https://host.test:8443/@scope/pkg', 'ftp://files.test/a:b', 'vscode://file/a']) {
            expect(anonymizeText(uri)).toBe(uri);
        }
    });

    it('redacts bearer tokens whatever the case, but not the word in prose', () => {
        expect(anonymizeText('authorization: bearer fakeToken123')).toBe(`authorization: bearer ${R}`);
        expect(anonymizeText('the bearer of good news')).toBe('the bearer of good news');
    });

    it('redacts Basic credentials in an Authorization header, but not the word in prose', () => {
        expect(anonymizeText('Authorization: Basic Ym9iOmZha2U=')).toBe(`Authorization: Basic ${R}`);
        expect(anonymizeText('Basic configuration')).toBe('Basic configuration');
    });
});

describe('private key blocks', () => {
    it('redacts PGP private keys', () => {
        const pgp = '-----BEGIN PGP PRIVATE KEY BLOCK-----\nfakefake\n=abcd\n-----END PGP PRIVATE KEY BLOCK-----';
        expect(anonymizeText(pgp)).toBe(
            `-----BEGIN PGP PRIVATE KEY BLOCK-----\n${R}\n-----END PGP PRIVATE KEY BLOCK-----`,
        );
    });

    it('redacts a key whose END marker was cut off', () => {
        expect(anonymizeText('-----BEGIN PRIVATE KEY-----\nMIIfake1\nfake2==\n\nnext: line')).toBe(
            `-----BEGIN PRIVATE KEY-----\n${R}\n\nnext: line`,
        );
    });
});

describe('identifiers joined with an underscore', () => {
    it.each([
        ['host_192.168.1.5_eth0', 'host_10.0.0.1_eth0'],
        ['id_550e8400-e29b-41d4-a716-446655440000', 'id_00000000-0000-0000-0000-000000000001'],
        ['if_3c:22:fb:aa:bb:cc', 'if_00:00:00:00:00:00'],
        ['card_4111111111111111', 'card_XXXXXXXXXXXX1111'],
        ['ssn_123-45-6789', 'ssn_000-00-0000'],
        ['key_AKIAFAKEFAKEFAKEFAKE', `key_${R}`],
        ['mail_to=john.doe@contoso.com_old', 'mail_to=user.name1@contoso.com_old'],
    ])('%s', (input, expected) => {
        expect(anonymizeText(input)).toBe(expected);
    });
});

describe('IPv6', () => {
    it.each([
        ['via fe80::1 dev eth0', 'via fd00::1 dev eth0'],
        ['listen [::1]:8080', 'listen [fd00::1]:8080'],
        ['fe80::1ff:fe23:4567:890a', 'fd00::1'],
        ['inet6 addr:2001:db8::1/64', 'inet6 addr:fd00::1/64'],
        ['2001:db8::1: unreachable', 'fd00::1: unreachable'],
        ['2001:db8::1-2001:db8::9', 'fd00::1-fd00::2'],
        ['::ffff:192.0.2.1', 'fd00::1'],
        ['1:2:3:4:5:6:7:8', 'fd00::1'],
    ])('maps %s', (input, expected) => {
        expect(anonymizeText(input)).toBe(expected);
    });

    it.each([
        '2026-07-30 18:12:00 started', 'took 12:34:56', '2026-07-30T18:12:00Z', '18:12:00.123',
        'std::dec', 'vector::fade', 'a::before { }', 'a::-webkit-scrollbar { }', 'xs[1::2]', 'xs[::-1]',
    ])('leaves %s alone', (input) => {
        expect(anonymizeText(input)).toBe(input);
    });
});

describe('credit cards next to other numbers', () => {
    it.each([
        ['4111 1111 1111 1111 12/27', 'XXXX XXXX XXXX 1111 12/27'],
        ['4111 1111 1111 1111 123', 'XXXX XXXX XXXX 1111 123'],
        ['4111111111111111 12/27', 'XXXXXXXXXXXX1111 12/27'],
        ['2 4111 1111 1111 1111', '2 XXXX XXXX XXXX 1111'],
        ['1234 4111 1111 1111 1111', '1234 XXXX XXXX XXXX 1111'],
        ['3782 822463 10005 1234', 'XXXX XXXXXX X0005 1234'],
    ])('%s', (input, expected) => {
        expect(anonymizeText(input)).toBe(expected);
    });

    it('never masks our own UUID surrogates', () => {
        const ids = Array.from({ length: 300 }, (_, i) => `${(i + 1).toString(16).padStart(8, 'a')}-aaaa-4aaa-8aaa-aaaaaaaaaaaa`);
        expect(anonymizeText(ids.join('\n'))).not.toContain('X');
    });
});

describe('emails and keywords', () => {
    it('replaces the whole of a non-ASCII local-part', () => {
        expect(anonymizeText('émile.zoé@contoso.com')).toBe('user.name1@contoso.com');
    });

    it('gives one persona to an address after punctuation', () => {
        expect(anonymizeText('-john.doe@a.com john.doe@a.com')).toBe('-user.name1@a.com user.name1@a.com');
    });

    it('applies keywords to whole labels of a domain name', () => {
        const customKeywords = { contoso: 'testltd', corp: 'acme' };
        expect(anonymizeText('https://portal.contoso.com/ cache.corp.local', { customKeywords })).toBe(
            'https://portal.testltd.com/ cache.acme.local',
        );
        expect(anonymizeText('config.yaml', { customKeywords: { CON: 'ABC' } })).toBe('config.yaml');
    });
});

describe('large input', () => {
    it.each([
        ['dotted run', 'a.'.repeat(40_000)],
        ['hex run', 'abcdef01'.repeat(40_000)],
        ['colon run', 'ab:'.repeat(100_000)],
        ['secret names', 'token_a_b_c_d_'.repeat(20_000)],
        ['open tags', '<password '.repeat(20_000)],
        ['names without values', 'name: password '.repeat(20_000)],
        ['log lines', '2026-07-30 18:12:00 host 192.0.2.1 bob@contoso.com token=fake1234\n'.repeat(5_000)],
    ])('handles a large %s quickly', (_name, text) => {
        const start = performance.now();
        anonymizeText(text, { totalDomainObfuscation: true });
        expect(performance.now() - start).toBeLessThan(2000);
    }, 120_000);
});
