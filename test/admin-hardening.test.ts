import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { safeNext } from '../lib/admin_html.ts';
import { ADMIN_HEADERS } from '../lib/app.ts';
import { createAlerter } from '../lib/alerts.ts';
import { parseRange } from '../lib/cidr.ts';
import { LINK_TTL_MS, LinkShelf } from '../lib/link_shelf.ts';
import { hasPlaceholder, isPlaceholder } from '../lib/placeholders.ts';
import { filePolicyProvider, parseConfig } from '../lib/policy.ts';
import { readSettings } from '../lib/settings.ts';
import { parseInterval } from '../lib/time.ts';
import {
    ADMIN_AUTH,
    ADMIN_PASSWORD,
    IPV4_ONE,
    adminToken,
    login,
    portOf,
    send as raw,
    startApp,
    tempDir,
    visit,
} from './helpers.ts';

// The admin port's smaller defences: what every answer carries, where the
// form token may come from, where a form may lead back to, reload-safe link
// pages, secrets copied from the examples, damaged rows in the state
// database, and the Status page's warning about alerts sent in clear.

const root = path.join(import.meta.dirname, '..');

// ---- E1: every answer of the admin port, not only the pages ----

const PLAIN = {
    'content-type': 'text/plain; charset=utf-8',
    'x-content-type-options': 'nosniff',
    'content-security-policy': "default-src 'none'; frame-ancestors 'none'",
    'cache-control': 'no-store',
};

const rawRequest = (port: number, text: string): Promise<string> =>
    new Promise((resolve, reject) => {
        const socket = net.connect(port, '127.0.0.1');
        let received = '';
        socket.on('data', (chunk) => (received += chunk.toString()));
        socket.on('end', () => {
            resolve(received);
        });
        socket.on('error', reject);
        socket.write(text);
        setTimeout(() => socket.end(), 300);
    });

test('every admin answer that is not a page is plain text that is not sniffed, run or framed', async (t) => {
    const R = await startApp(t);
    const token = await adminToken(R);
    const answers = [
        await R.admin.get('/admin/').expect(401),
        await R.admin
            .get('/admin/')
            .set('authorization', 'Basic ' + Buffer.from('admin:wrong').toString('base64'))
            .expect(401),
        await R.admin.get('/admin/nothing-here').set('authorization', ADMIN_AUTH).expect(404),
        await R.admin.get('/admin/<b>x</b>').set('authorization', ADMIN_AUTH).expect(404),
        await R.admin.get('/admin/delete').set('authorization', ADMIN_AUTH).expect(405),
        await raw({ port: R.admin.port, method: 'PUT', path: '/admin/', headers: { authorization: ADMIN_AUTH } }),
        await R.admin
            .post('/admin/delete')
            .set('authorization', ADMIN_AUTH)
            .form({ token: 'wrong', ip: 'all' })
            .expect(403),
        await R.admin.post('/admin/delete').set('authorization', ADMIN_AUTH).form({ token }).expect(400),
        await R.admin.post('/admin/theme').set('authorization', ADMIN_AUTH).form({ token: 'wrong' }).expect(403),
        // a redirect, too
        await R.admin.get('/admin').set('authorization', ADMIN_AUTH).expect(303),
    ];
    for (const answer of answers) {
        for (const [name, value] of Object.entries(PLAIN)) {
            assert.equal(answer.headers[name], value, `${answer.status}: ${name}`);
        }
        assert.equal(answer.headers['referrer-policy'], 'no-referrer');
    }
    // the router's own 400, before any handler runs
    const bare = await rawRequest(portOf(R.adminServer), 'GET http://[ HTTP/1.1\r\nHost: [\r\n\r\n');
    assert.match(bare, /^HTTP\/1\.1 400/);
    assert.match(bare, /\r\nx-content-type-options: nosniff\r\n/i);
    assert.match(bare, /\r\ncontent-security-policy: default-src 'none'; frame-ancestors 'none'\r\n/i);
    assert.match(bare, /\r\ncontent-type: text\/plain; charset=utf-8\r\n/i);
    // and a page still has its own strict policy, with its nonce
    const page = await R.admin.get('/admin/').set('authorization', ADMIN_AUTH).expect(200);
    assert.equal(page.headers['content-type'], 'text/html; charset=utf-8');
    assert.match(
        String(page.headers['content-security-policy']),
        /^default-src 'none'; script-src 'nonce-[\w-]+'; style-src 'nonce-[\w-]+';/,
    );
    assert.deepEqual(
        Object.keys(ADMIN_HEADERS)
            .map((name) => name.toLowerCase())
            .sort(),
        ['cache-control', 'content-security-policy', 'content-type', 'referrer-policy', 'x-content-type-options'],
    );
});

// ---- L3: the form token travels in the body and nowhere else ----

test('the delete token is taken from the form body only, never from the address or a header', async (t) => {
    const R = await startApp(t);
    const token = await adminToken(R);
    const del = (address: string) => R.admin.post(address).set('authorization', ADMIN_AUTH);
    await login(R, IPV4_ONE).expect(200);
    await del(`/admin/delete?ip=${IPV4_ONE}&whitelist=&token=${token}`).expect(403);
    await del(`/admin/delete?ip=${IPV4_ONE}&whitelist=`).set('x-csrf-token', token).expect(403);
    await del(`/admin/delete?ip=${IPV4_ONE}&whitelist=`).set('x-token', token).expect(403);
    await del(`/admin/delete?ip=${IPV4_ONE}&whitelist=&token=wrong`).form({ token }).expect(303);
    await visit(R, '/verify', IPV4_ONE, '/').set('x-nipw-key', 'GoodKey1').expect(403);
});

// ---- safeNext: same-origin paths of the admin pages only ----

test('a form leads back only to a plain path of the admin pages', () => {
    const fallback = '/admin/';
    for (const good of [
        '/admin',
        '/admin/',
        '/admin/services/films',
        '/admin/invites?service=films',
        '/admin/visitor?service=films&ip=1.2.3.4',
        '/admin/visitor?service=films&ip=2001%3Adb8%3A%3A1',
    ]) {
        assert.equal(safeNext(good, fallback), good, good);
    }
    for (const bad of [
        null,
        undefined,
        '',
        'https://evil.example/admin/',
        '//evil.example/admin/',
        '/\\evil.example',
        '/admin//evil.example',
        '/admin/../../x',
        '/admin/./services',
        '/admin/%2e%2e/x',
        '/admin/%2E%2e/x',
        '/admin/%2fevil',
        '/admin/%5cevil',
        '/admin/%00',
        '/admin/%zz',
        '/admin/\tx',
        '/adminx',
        '/admin/services/films#x',
        'javascript:alert(1)',
        '/admin/?next=//evil',
    ]) {
        assert.equal(safeNext(bad, fallback), fallback, String(bad));
    }
});

// ---- L12: the pages that show a link are safe to reload ----

const KEY = 'films-secret-key-0123456789';
const filmsPolicy = () =>
    filePolicyProvider(
        parseConfig(
            JSON.stringify({ sites: { films: { keys: [KEY], publicUrl: 'https://films.example.com' } } }),
            parseInterval,
            parseRange,
        ).sites,
    );

test('making an invite redirects to the page that shows its link once; reloading or sending the form again makes nothing', async (t) => {
    const R = await startApp(t, { policy: filmsPolicy() });
    const admin = (address: string) => R.admin.get(address).set('authorization', ADMIN_AUTH);
    const newPage = (await admin('/admin/invites/new?service=films').expect(200)).text;
    const field = (name: string) => new RegExp(`name="${name}" value="([\\w-]+)"`).exec(newPage)?.[1] ?? '';
    const form = {
        token: field('token'),
        once: field('once'),
        site: 'films',
        label: 'Holiday TV',
        redeem: '24h',
        access: '4h',
        idle: 'default',
    };
    assert.ok(form.once.length > 20, 'the form carries a value of its own');
    // the dialog's check first: it makes nothing and does not use the form up
    await R.admin
        .post('/admin/invites/create')
        .set('authorization', ADMIN_AUTH)
        .form({ ...form, check: '1' })
        .expect(204);

    const send = () => R.admin.post('/admin/invites/create').set('authorization', ADMIN_AUTH).form(form);
    // straight to the transport: the helper's client would follow the redirect
    const post = (fields: Record<string, string>) =>
        raw({
            port: R.admin.port,
            method: 'POST',
            path: '/admin/invites/create',
            headers: { authorization: ADMIN_AUTH, 'content-type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams(fields).toString(),
        });
    const first = await post(form);
    assert.equal(first.status, 303);
    const location = first.headers.location ?? '';
    assert.match(location, /^\/admin\/invites\/link\?show=[\w-]+$/);
    assert.equal(first.text, '', 'the answer to the POST holds the link');

    const shown = await admin(location).expect(200);
    const link = /<code id="invite-link">([^<]*)<\/code>/.exec(shown.text)?.[1] ?? '';
    assert.match(link, /^https:\/\/films\.example\.com\/\?[\w-]{43}$/);
    const token = link.slice(link.indexOf('?') + 1);
    assert.match(shown.text, /Showing the QR code is the safest way to hand the link over/);

    // a reload, or Back and Forward: shown already, and the token is not there
    const again = await admin(location).expect(410);
    assert.ok(again.text.includes('This link was shown once and is not kept'), 'the page says it was shown');
    assert.ok(!again.text.includes(token));
    // the same form sent again (a double click, Back and Send) leads to the same page and makes nothing
    const twice = await post(form);
    assert.equal(twice.status, 303);
    assert.equal(twice.headers.location, location);
    await send().expect(410);
    const list = (await admin('/admin/invites').expect(200)).text;
    assert.equal([...list.matchAll(/data-invite="/g)].length, 1, 'a second invite was made');
    // a new form makes a new invite
    await post({ ...form, once: 'another-form-0000000000000000' }).then((reply) => {
        assert.equal(reply.status, 303);
    });
    assert.equal([...(await admin('/admin/invites').expect(200)).text.matchAll(/data-invite="/g)].length, 2);
    // an address that was never given out
    await admin('/admin/invites/link?show=nothing').expect(410);
    await admin('/admin/invites/link').expect(410);
});

test('"New link" redirects too: a reload does not make the link change again', async (t) => {
    const R = await startApp(t, { policy: filmsPolicy() });
    const admin = (address: string) => R.admin.get(address).set('authorization', ADMIN_AUTH);
    const token = await adminToken(R);
    const post = (address: string, fields: Record<string, string>) =>
        raw({
            port: R.admin.port,
            method: 'POST',
            path: address,
            headers: { authorization: ADMIN_AUTH, 'content-type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams(fields).toString(),
        });
    await post('/admin/invites/create', {
        token,
        site: 'films',
        label: 'TV',
        redeem: '24h',
        access: '4h',
        idle: 'default',
    });
    const id = /data-invite="([\w-]+)"/.exec((await admin('/admin/invites').expect(200)).text)?.[1] ?? '';
    const ask = (await admin(`/admin/invites/relink?invite=${id}`).expect(200)).text;
    const once = /name="once" value="([\w-]+)"/.exec(ask)?.[1] ?? '';
    const first = await post('/admin/invites/relink', { token, invite: id, once });
    assert.equal(first.status, 303);
    const location = first.headers.location ?? '';
    const page = await admin(location).expect(200);
    assert.match(page.text, /New link created/);
    const link = /<code id="invite-link">([^<]*)<\/code>/.exec(page.text)?.[1] ?? '';
    await admin(location).expect(410);
    const again = await post('/admin/invites/relink', { token, invite: id, once });
    assert.equal(again.headers.location, location, 'sending the form again made another link');
    // the link that was shown still works: it was not replaced behind the admin's back
    await visit(R, '/verify?films', IPV4_ONE, link.slice(link.indexOf('/?'))).expect(200);
});

test('the shelf of links forgets what is too old and keeps few', () => {
    let now = 1_000_000;
    const shelf = new LinkShelf(() => now);
    const link = { inviteId: 'a', token: 't', kind: 'created' as const, saved: true, customAccess: false };
    const id = shelf.put(link, 'form-1');
    assert.equal(shelf.madeBy('form-1'), id);
    assert.equal(shelf.madeBy(''), undefined);
    now += LINK_TTL_MS + 1;
    assert.equal(shelf.take(id), undefined, 'an old link is still shown');
    for (let n = 0; n < 80; n++) shelf.put({ ...link, inviteId: String(n) });
    assert.ok(shelf.size <= 50);
    const last = shelf.put(link);
    assert.deepEqual(shelf.take(last), link);
    assert.equal(shelf.take(last), undefined);
});

// ---- secrets copied from the examples ----

const fileText = (name: string): string => fs.readFileSync(path.join(root, name), 'utf8');

test('every secret of the examples and docs is refused at start-up', () => {
    const example = JSON.parse(fileText('pinhole.example.json')) as {
        services: Record<string, { keys: (string | { key: string })[] }>;
    };
    const exampleKeys = Object.values(example.services).flatMap((site) =>
        site.keys.map((key) => (typeof key === 'string' ? key : key.key)),
    );
    const docs = ['README.md', 'docs/configuration.md', 'docs/admin-panel.md', 'docs/invites.md']
        .map(fileText)
        .join('\n');
    const docKeys = [...docs.matchAll(/"key": "([^".]+)"/g), ...docs.matchAll(/"keys": \["([^".]+)"\]/g)].map(
        (found) => found[1] ?? '',
    );
    const totps = [...docs.matchAll(/"totp": \["([A-Z2-7]+)"\]/g)].map((found) => found[1] ?? '');
    const passwords = [...`${docs}\n${fileText('docker-compose.yaml')}`.matchAll(/ADMIN_PASSWORD=(\S+)/g)].map(
        (found) => found[1] ?? '',
    );
    const headerSecrets = [...docs.matchAll(/x-nipw-([a-z0-9]{16,64})-/g)].map((found) => found[1] ?? '');
    const all = [...exampleKeys, ...docKeys, ...totps, ...passwords, ...headerSecrets];
    assert.ok(exampleKeys.length >= 4 && docKeys.length >= 4 && totps.length >= 1 && passwords.length >= 1, all.join());
    for (const secret of all) assert.ok(isPlaceholder(secret), `not refused: ${secret}`);
    for (const line of `${fileText('.env.example')}\n${fileText('docker-compose.yaml')}`.split('\n')) {
        const url = /ALERT_(?:WEBHOOK|NTFY)_URL=(\S+)/.exec(line)?.[1];
        if (url !== undefined) assert.ok(hasPlaceholder(url), `not refused: ${url}`);
    }
    // and a real secret is not
    for (const own of ['9d1f0c3b7e2a4d68b5c1e0f9a7b3d2c4', 'my-own-long-random-key-4711', 'GEZDGNBVGY3TQOJQ']) {
        assert.equal(isPlaceholder(own), false, own);
    }
});

test('settings: a secret copied from an example is refused, naming where it is and never what it is', () => {
    const config = (sites: Record<string, unknown>) => JSON.stringify({ services: sites });
    const read = (env: Record<string, string>, text = config({ films: { keys: ['own-long-random-key-0001'] } })) =>
        readSettings(env, () => text, parseInterval, parseRange);
    const file = { CONFIG_FILE: '/x.json' };
    const refused: [Record<string, string>, string | undefined, RegExp][] = [
        [
            file,
            config({ films: { keys: ['replace-with-a-long-random-key-of-your-own'] } }),
            /^service "films": key #1 is an example value/,
        ],
        [
            file,
            config({ films: { keys: [{ label: 'Mum', key: 'Paste-A-Long-Random-Key-Here' }] } }),
            /the key labelled "Mum" is an example/,
        ],
        [
            file,
            config({ films: { keys: ['own-long-random-key-0001'], totp: ['jbswy3dpehpk3pxp'] } }),
            /a "totp" secret is the example/,
        ],
        [
            { ...file, ADMIN_PORT: '3001', ADMIN_PASSWORD: 'replace-with-a-long-password' },
            undefined,
            /^ADMIN_PASSWORD is an example/,
        ],
        [{ HEADER_SECRET: '0f3a9c2b7d5e4a61' }, undefined, /^HEADER_SECRET is an example/],
        [
            { ...file, ALERT_NTFY_URL: 'https://ntfy.sh/replace-with-a-long-random-topic' },
            undefined,
            /^ALERT_NTFY_URL still holds/,
        ],
        [
            { ...file, ALERT_WEBHOOK_URL: 'https://hooks.example.com/pinhole?token=replace-me' },
            undefined,
            /^ALERT_WEBHOOK_URL still holds/,
        ],
        [
            { ...file, ALERT_NTFY_URL: 'https://ntfy.sh/own-topic-4711', ALERT_NTFY_TOKEN: 'your-token' },
            undefined,
            /^ALERT_NTFY_TOKEN is an example/,
        ],
    ];
    for (const [env, text, message] of refused) {
        assert.throws(
            () => read(env, text),
            (error: unknown) => {
                assert.ok(error instanceof Error);
                assert.match(error.message, message);
                assert.ok(!/replace-with|paste-a|jbswy|0f3a9c/i.test(error.message), error.message);
                return true;
            },
        );
    }
    assert.doesNotThrow(() => read({ ...file, ADMIN_PORT: '3001', ADMIN_PASSWORD: ADMIN_PASSWORD }));
});

test('started with the example policy file, the app refuses to run, with one crit line', async () => {
    const child = spawn('node', ['index.ts'], {
        cwd: root,
        env: { PATH: process.env['PATH'] ?? '', HOST: '127.0.0.1', PORT: '0', CONFIG_FILE: 'pinhole.example.json' },
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    let output = '';
    child.stdout.on('data', (chunk: Buffer) => (output += chunk.toString()));
    child.stderr.on('data', (chunk: Buffer) => (output += chunk.toString()));
    const code = await new Promise<number | null>((resolve) => child.on('close', resolve));
    assert.equal(code, 1, output);
    const crit = output.split('\n').filter((line) => line.includes('"level":"crit"'));
    assert.equal(crit.length, 1, output);
    assert.match(crit[0] ?? '', /Configuration error: service \\"default\\": key #1 is an example value/);
    assert.ok(!output.includes('replace-with-a-long-random-key-of-your-own'), 'the example key is in the log');
});

// ---- damaged rows in the state database ----

test('damaged rows in the state database are left out, and every admin page still renders', async (t) => {
    const file = path.join(tempDir(t), 'state.db');
    const now = Date.UTC(2030, 0, 1, 12);
    {
        const first = await startApp(t, { policy: filmsPolicy(), stateFile: file, now: () => now });
        first.app.persistence.start();
        await visit(first, '/verify?films', IPV4_ONE, `/?${KEY}`).expect(200);
        const token = await adminToken(first);
        await first.admin
            .post('/admin/invites/create')
            .set('authorization', ADMIN_AUTH)
            .form({ token, site: 'films', label: 'TV', redeem: '24h', access: '4h', idle: 'default' })
            .expect(200);
        assert.ok(first.app.persistence.shutdown());
    }
    const db = new DatabaseSync(file);
    const hash = 'a'.repeat(64);
    db.exec(`
        INSERT INTO whitelist_entries (site, ip, created_at, last_seen_at, key_hash, country) VALUES ('films', 'not an address', ${now}, ${now}, '${hash}', '');
        INSERT INTO whitelist_entries (site, ip, created_at, last_seen_at, key_hash, country) VALUES ('films', '9.9.9.9', 'garbage', ${now}, '${hash}', '');
        INSERT INTO invites (id, token_hash, site, label, created_at, redeem_by, access_ms) VALUES ('bad1', '${'b'.repeat(64)}', 'films', 'Broken', 'yesterday', ${now + 1000}, 3600000);
        INSERT INTO invites (id, token_hash, site, label, created_at, redeem_by, access_ms) VALUES ('bad2', 'short', 'films', 'Broken', ${now}, ${now + 1000}, 3600000);
        INSERT INTO invites (id, token_hash, site, label, created_at, redeem_by, access_ms, bound_ip) VALUES ('bad3', '${'c'.repeat(64)}', 'films', 'Broken', ${now}, ${now + 1000}, 3600000, 'nowhere');
        INSERT INTO activity (at, kind, severity, site, ip, label, count) VALUES ('soon', 'login', 'info', 'films', '1.1.1.1', 'x', 1);
        INSERT INTO activity (at, kind, severity, site, ip, label, count) VALUES (${now}, 'no_such_kind', 'info', 'films', '1.1.1.1', 'x', 1);
        INSERT INTO activity (at, kind, severity, site, ip, label, count) VALUES (${now}, 'kick', 'shouting', 'films', 'not-an-ip', 'x', 1);
        INSERT INTO activity (at, kind, severity, site, ip, label, count) VALUES (${now}, 'kick', 'loud', 'films', '1.1.1.1', 'Odd severity', 1);
        INSERT INTO traffic_day (bucket, site, key_label, ip, requests, bytes_down, bytes_up) VALUES (${now}, '<b>', '', '', 1, 1, 1);
    `);
    db.close();

    const lines: string[] = [];
    const original = console.log;
    console.log = (line) => lines.push(String(line));
    let second: Awaited<ReturnType<typeof startApp>>;
    try {
        second = await startApp(t, { policy: filmsPolicy(), stateFile: file, now: () => now, logLevel: 'info' });
    } finally {
        console.log = original;
    }
    const warning = lines.find((line) => line.includes('Ignored damaged rows'));
    assert.ok(warning, lines.join('\n'));
    assert.match(warning, /invites: 3, entries: 2, events: 3, traffic: 1/);
    // what was sound is all there
    await visit(second, '/verify?films', IPV4_ONE, '/').expect(200);
    const pages = [
        '/admin/',
        '/admin/services',
        '/admin/services/films',
        `/admin/visitor?service=films&ip=${IPV4_ONE}`,
        '/admin/keys',
        '/admin/invites',
        '/admin/activity',
        '/admin/status',
        '/admin/setup',
    ];
    for (const page of pages) {
        const seen = await second.admin.get(page).set('authorization', ADMIN_AUTH).expect(200);
        assert.ok(!seen.text.includes('Broken'), page);
    }
    const activity = (await second.admin.get('/admin/activity').set('authorization', ADMIN_AUTH).expect(200)).text;
    // an unknown severity is read as the kind's own
    assert.ok(
        activity.includes('<li class="sev-notice" data-kind="kick">'),
        'the event with an unknown severity is not shown',
    );
    assert.ok(!activity.includes('no_such_kind') && !activity.includes('not-an-ip'), 'a damaged event is shown');
    // the damaged rows are still in the file, untouched
    const check = new DatabaseSync(file, { readOnly: true });
    try {
        assert.equal(check.prepare("SELECT COUNT(*) AS n FROM invites WHERE id LIKE 'bad%'").get()?.['n'], 3);
    } finally {
        check.close();
    }
});

// ---- L10: alerts sent in clear ----

test('the Status page warns about an alert destination reached over plain http, its token and a name any device can answer to', async (t) => {
    const alerts = createAlerter(
        {
            webhookUrl: 'http://192.168.1.20:8080/hook',
            ntfyUrl: 'http://ntfy.local/pinhole',
            ntfyToken: 'tk_own-token-4711',
        },
        { now: Date.now, sender: () => Promise.resolve(), countryOf: () => undefined },
    );
    const R = await startApp(t, { alerts });
    const page = (await R.admin.get('/admin/status').set('authorization', ADMIN_AUTH).expect(200)).text;
    const warningOf = (kind: string) =>
        new RegExp(`<p class="note warn" data-plain-http="${kind}">([^<]*)</p>`).exec(page)?.[1] ?? '';
    const ntfy = warningOf('ntfy');
    assert.match(ntfy, /Alerts to ntfy\.local are sent over plain http, unencrypted/);
    assert.match(ntfy, /The ntfy access token \(ALERT_NTFY_TOKEN\) is sent with every alert/);
    assert.match(
        ntfy,
        /ntfy\.local is a name, not an address: any device on your network that answers to that name receives the alerts/,
    );
    const webhook = warningOf('webhook');
    assert.match(webhook, /Alerts to 192\.168\.1\.20:8080 are sent over plain http/);
    assert.ok(!webhook.includes('token') && !webhook.includes('a name, not an address'), webhook);
    assert.ok(!page.includes('tk_own-token-4711'), 'the token is on the page');

    const https = createAlerter(
        { ntfyUrl: 'https://ntfy.example.com/pinhole', ntfyToken: 'tk_own-token-4711' },
        { now: Date.now, sender: () => Promise.resolve(), countryOf: () => undefined },
    );
    const S = await startApp(t, { alerts: https });
    const quiet = (await S.admin.get('/admin/status').set('authorization', ADMIN_AUTH).expect(200)).text;
    assert.ok(!quiet.includes('data-plain-http'));
});
