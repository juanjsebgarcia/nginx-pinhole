import { test } from 'node:test';
import type { TestContext } from 'node:test';
import assert from 'node:assert/strict';
import { createAlerter } from '../lib/alerts.ts';
import { parseRange } from '../lib/cidr.ts';
import { isPrefetch, isPreviewOrPrefetch, landingPath, visitorMethod } from '../lib/invite_release.ts';
import { filePolicyProvider, parseConfig } from '../lib/policy.ts';
import { parseInterval } from '../lib/time.ts';
import { ADMIN_AUTH, IPV4_ONE, IPV4_TWO, send, startApp } from './helpers.ts';
import type { Reply } from './helpers.ts';
import type { IncomingMessage } from 'node:http';

// The guest's side of an invite: opening the link shows a page with a Release
// button, and only the POST it sends uses the invite (docs/invites.md).

const KEY = 'films-secret-key-0123456789';
const policy = () =>
    filePolicyProvider(
        parseConfig(
            JSON.stringify({ sites: { films: { keys: [KEY], publicUrl: 'https://films.example.com' } } }),
            parseInterval,
            parseRange,
        ).sites,
    );

const BROWSER =
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';
// what a browser sends when a person opens a link or presses a form's button
const NAVIGATION = { 'user-agent': BROWSER, 'sec-fetch-dest': 'document', 'sec-fetch-mode': 'navigate' };

const rig = async (t: TestContext) => {
    const sent: Record<string, unknown>[] = [];
    const alerts = createAlerter(
        { webhookUrl: 'https://hooks.example.com/pinhole' },
        {
            now: Date.now,
            sender: (request) => {
                sent.push(JSON.parse(request.body) as Record<string, unknown>);
                return Promise.resolve();
            },
            countryOf: () => undefined,
        },
    );
    const R = await startApp(t, { policy: policy(), alerts });
    const page = await R.admin.get('/admin/invites').set('authorization', ADMIN_AUTH).expect(200);
    const csrf = /name="token" value="([\w-]+)"/.exec(page.text)?.[1] ?? '';
    const created = await R.admin
        .post('/admin/invites/create')
        .set('authorization', ADMIN_AUTH)
        .form({ token: csrf, site: 'films', label: 'Holiday TV', redeem: '24h', access: '4h', idle: 'default' })
        .expect(200);
    const token = /\?([\w-]{43})<\/code>/.exec(created.text)?.[1] ?? '';
    assert.equal(token.length, 43, 'the page shows the link');
    // one request as the proxy asks about it: `method` is what the proxy says the visitor's was
    const ask = (
        ip: string,
        {
            method,
            via = 'x-original-method',
            uri = `/?${token}`,
            headers = NAVIGATION,
        }: { method?: string; via?: string; uri?: string; headers?: Record<string, string> } = {},
    ) => {
        const call = R.get('/verify?films').set('x-forwarded-for', ip).set('x-original-uri', uri);
        for (const [name, value] of Object.entries(headers)) call.set(name, value);
        if (method !== undefined) call.set(via, method);
        return call;
    };
    const keyless = (ip: string) => R.get('/verify?films').set('x-forwarded-for', ip).set('x-original-uri', '/');
    const release = (ip: string, uri = `/?${token}`) =>
        R.get('/release?films').set('x-forwarded-for', ip).set('x-original-uri', uri);
    const settle = () => new Promise<void>((resolve) => setImmediate(resolve));
    return { R, token, ask, keyless, release, sent, settle };
};

test('opening an invite link shows the Release page and uses nothing; the page is strict and holds no token', async (t) => {
    const { token, ask, keyless } = await rig(t);
    for (let n = 0; n < 3; n++) {
        const seen = await ask(IPV4_ONE, { method: 'GET' }).expect(401);
        assert.match(seen.text, /<form method="post"><button type="submit">Release<\/button><\/form>/);
        assert.match(seen.text, /<h1>Invitation to films<\/h1>/);
        assert.ok(!seen.text.includes(token), 'the page repeats the token');
        assert.ok(!seen.text.includes('Holiday TV'), 'the page shows the label');
        assert.equal(seen.headers['content-type'], 'text/html; charset=utf-8');
        assert.equal(seen.headers['x-content-type-options'], 'nosniff');
        assert.equal(seen.headers['referrer-policy'], 'no-referrer');
        assert.equal(seen.headers['cache-control'], 'no-store, private');
        const csp = String(seen.headers['content-security-policy']);
        const nonce = /style-src 'nonce-([\w-]+)'/.exec(csp)?.[1];
        assert.ok(nonce, csp);
        assert.match(
            csp,
            /^default-src 'none'; style-src 'nonce-[\w-]+'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'$/,
        );
        assert.ok(seen.text.includes(`<style nonce="${nonce}">`));
        assert.ok(!/<script/i.test(seen.text), 'the page has a script');
        await keyless(IPV4_ONE).expect(403);
    }
    // HEAD and anything that is not a POST is the same
    await ask(IPV4_ONE, { method: 'HEAD' }).expect(401);
});

test('the Release page is in the language the browser asks for', async (t) => {
    const { ask } = await rig(t);
    const seen = await ask(IPV4_ONE, {
        method: 'GET',
        headers: { ...NAVIGATION, 'accept-language': 'de-DE,de;q=0.9' },
    }).expect(401);
    assert.match(seen.text, /<html lang="de">/);
    assert.match(seen.text, />Freigeben<\/button>/);
    assert.equal(seen.headers['content-language'], 'de');
});

test('pressing Release uses the invite: through nginx the answer is 401 and /release sends the guest on without the token', async (t) => {
    const { ask, keyless, release, sent, settle } = await rig(t);
    // a POST without the token is nothing
    await ask(IPV4_ONE, { method: 'POST', uri: '/web/index.html' }).expect(403);
    await ask(IPV4_ONE, { method: 'POST' }).expect(401, '');
    await keyless(IPV4_ONE).expect(200);
    await settle();
    assert.equal(sent.filter((alert) => alert['event'] === 'invite_redeemed').length, 1);
    // nginx's error_page then asks /release, which leads on to the service
    const onward = await release(IPV4_ONE).expect(303);
    assert.equal(onward.headers.location, '/');
    assert.equal(onward.headers['referrer-policy'], 'no-referrer');
    // from anywhere else the link is spent, and /release says no more than that
    const elsewhere = await release(IPV4_TWO).expect(403);
    assert.match(elsewhere.text, /<h1>This link cannot be used<\/h1>/);
    assert.ok(!elsewhere.text.includes('<form'));
});

test('after a logout the guest gets the Release page again, from the same address only', async (t) => {
    const { ask, keyless, release, sent, settle } = await rig(t);
    await ask(IPV4_ONE, { method: 'POST' }).expect(401);
    await keyless(IPV4_ONE).expect(200);
    // a ?LOGOUT that another site asks for changes nothing
    const image = {
        ...NAVIGATION,
        'sec-fetch-site': 'cross-site',
        'sec-fetch-dest': 'image',
        'sec-fetch-mode': 'no-cors',
    };
    await ask(IPV4_ONE, { method: 'GET', uri: '/?LOGOUT', headers: image }).expect(200);
    const link = { ...NAVIGATION, 'sec-fetch-site': 'cross-site' };
    await ask(IPV4_ONE, { method: 'GET', uri: '/?LOGOUT', headers: link }).expect(200);
    await keyless(IPV4_ONE).expect(200);
    // opened directly, it logs out
    await ask(IPV4_ONE, {
        method: 'GET',
        uri: '/?LOGOUT',
        headers: { ...NAVIGATION, 'sec-fetch-site': 'none' },
    }).expect(403);
    await keyless(IPV4_ONE).expect(403);
    // the link shows the Release page again, through /verify and through /release
    const again = await ask(IPV4_ONE, { method: 'GET' }).expect(401);
    assert.match(again.text, /<button type="submit">Release<\/button>/);
    assert.match((await release(IPV4_ONE).expect(401)).text, /<button type="submit">Release<\/button>/);
    await keyless(IPV4_ONE).expect(403);
    // from another address it is refused, as any bound invite is
    await ask(IPV4_TWO, { method: 'GET' }).expect(403);
    await release(IPV4_TWO).expect(403);
    // pressing Release lets the address back in and leads on to the service
    await ask(IPV4_ONE, { method: 'POST' }).expect(401, '');
    await keyless(IPV4_ONE).expect(200);
    assert.equal((await release(IPV4_ONE).expect(303)).headers.location, '/');
    await settle();
    assert.equal(sent.filter((alert) => alert['event'] === 'invite_redeemed').length, 2);
});

test('forward auth that hands the answer on (Caddy, Traefik) gets the redirect itself, to the path the link was opened at', async (t) => {
    const { token, ask, keyless } = await rig(t);
    const page = await ask(IPV4_ONE, { method: 'GET', via: 'x-forwarded-method', uri: `/web/?${token}` }).expect(401);
    assert.match(page.text, /<button type="submit">Release<\/button>/);
    const seen = await ask(IPV4_ONE, { method: 'post', via: 'x-forwarded-method', uri: `/web/?${token}` }).expect(303);
    assert.equal(seen.headers.location, '/web/');
    await keyless(IPV4_ONE).expect(200);
});

test('a prefetch, a link preview or a scanner never uses the invite', async (t) => {
    const { ask, keyless } = await rig(t);
    const tries: Record<string, string>[] = [
        { 'user-agent': 'Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)' },
        { 'user-agent': 'facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)' },
        { 'user-agent': 'WhatsApp/2.23.20.0 A' },
        { 'user-agent': 'TelegramBot (like TwitterBot)' },
        { 'user-agent': 'Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)' },
        { ...NAVIGATION, 'sec-purpose': 'prefetch;prerender' },
        { ...NAVIGATION, purpose: 'prefetch' },
        { ...NAVIGATION, 'x-moz': 'prefetch' },
    ];
    for (const headers of tries) {
        await ask(IPV4_ONE, { method: 'GET', headers }).expect(401);
        await keyless(IPV4_ONE).expect(403);
    }
    // a POST that the browser marks as a prefetch is no press of the button
    for (const headers of tries.slice(5)) {
        await ask(IPV4_ONE, { method: 'POST', headers }).expect(401);
        await keyless(IPV4_ONE).expect(403);
    }
    // one that does not open a page (an image, a fetch()) is not even read as a link
    for (const method of ['GET', 'POST']) {
        const headers = { ...NAVIGATION, 'sec-fetch-dest': 'image', 'sec-fetch-mode': 'no-cors' };
        await ask(IPV4_ONE, { method, headers }).expect(403);
        await keyless(IPV4_ONE).expect(403);
    }
    // a person pressing the button in an app's own browser, which names the app, is let in
    await ask(IPV4_ONE, { method: 'POST', headers: { ...NAVIGATION, 'user-agent': `${BROWSER} Teams/1.6` } }).expect(
        401,
    );
    await keyless(IPV4_ONE).expect(200);
});

test('a proxy that passes no method redeems on opening, as before, but not for a preview, and says so in the log', async (t) => {
    const { ask, keyless } = await rig(t);
    await ask(IPV4_ONE, { headers: { 'user-agent': 'Slackbot-LinkExpanding 1.0' } }).expect(403);
    await keyless(IPV4_ONE).expect(403);
    await ask(IPV4_ONE, { headers: { ...NAVIGATION, 'sec-purpose': 'prefetch' } }).expect(403);
    await keyless(IPV4_ONE).expect(403);
    await ask(IPV4_ONE).expect(200);
    await keyless(IPV4_ONE).expect(200);
});

test('a preview of a link already in use is refused without an invite_reuse alert; a person opening it raises one', async (t) => {
    const { ask, sent, settle } = await rig(t);
    await ask(IPV4_ONE, { method: 'POST' }).expect(401);
    await ask(IPV4_TWO, { method: 'GET', headers: { 'user-agent': 'facebookexternalhit/1.1' } }).expect(403);
    await settle();
    assert.equal(sent.filter((alert) => alert['event'] === 'invite_reuse').length, 0);
    await ask(IPV4_TWO, { method: 'GET' }).expect(403);
    await settle();
    assert.equal(sent.filter((alert) => alert['event'] === 'invite_reuse').length, 1);
});

test('/release changes nothing and says nothing about links it does not know', async (t) => {
    const { token, release, keyless, R } = await rig(t);
    // a pending link: the page with the button, as often as asked
    for (let n = 0; n < 2; n++) assert.match((await release(IPV4_ONE).expect(401)).text, /Release<\/button>/);
    await keyless(IPV4_ONE).expect(403);
    const refusals = [
        release(IPV4_ONE, `/?${'x'.repeat(43)}`),
        release(IPV4_ONE, '/'),
        R.get('/release?nosuch').set('x-forwarded-for', IPV4_ONE).set('x-original-uri', `/?${token}`),
        R.get('/release?fi%20lms').set('x-forwarded-for', IPV4_ONE).set('x-original-uri', `/?${token}`),
        R.get('/release?films').set('x-forwarded-for', 'nonsense').set('x-original-uri', `/?${token}`),
        R.get('/release?films').set('x-forwarded-for', [IPV4_ONE, IPV4_TWO]).set('x-original-uri', `/?${token}`),
        R.get('/release?films').set('x-forwarded-for', IPV4_ONE),
    ];
    const bodies = new Set<string>();
    for (const refusal of refusals) {
        const seen = await refusal.expect(403);
        bodies.add(seen.text.replace(/nonce-[\w-]+|nonce="[\w-]+"/g, ''));
    }
    assert.equal(bodies.size, 1, 'the refusals differ');
    // only GET, as for everything on this port
    await R.post('/release?films').set('x-forwarded-for', IPV4_ONE).set('x-original-uri', `/?${token}`).expect(405);
});

test('a HEAD of an invite link gets the answer a GET gets, without a body, and logs no error', async (t) => {
    // nginx's error_page passes a HEAD on to /release as a HEAD
    const { token, release, R } = await rig(t);
    const head = (uri: string) =>
        send({
            port: R.port,
            method: 'HEAD',
            path: '/release?films',
            headers: { 'x-forwarded-for': IPV4_ONE, 'x-original-uri': uri },
        });
    const lines: string[] = [];
    const original = console.log;
    console.log = (line) => lines.push(String(line));
    let pending: Reply;
    let unknown: Reply;
    try {
        pending = await head(`/?${token}`);
        unknown = await head(`/?${'x'.repeat(43)}`);
    } finally {
        console.log = original;
    }
    assert.equal(pending.status, 401);
    assert.equal(pending.text, '');
    assert.match(pending.headers['content-type'] ?? '', /^text\/html/);
    assert.equal(pending.headers['cache-control'], 'no-store, private');
    assert.equal(unknown.status, 403);
    assert.equal(unknown.text, '');
    assert.ok(!lines.some((line) => line.includes('Unsupported method')), 'the HEAD was refused');
    // a HEAD uses nothing: the link is still pending
    assert.match((await release(IPV4_ONE).expect(401)).text, /Release<\/button>/);
    // and HEAD is answered on /release only
    assert.equal((await send({ port: R.port, method: 'HEAD', path: '/approve' })).status, 405);
});

test('the method of the visitor, previews and prefetches, and the path after a release', () => {
    const req = (headers: Record<string, string | string[]>) =>
        ({
            headersDistinct: Object.fromEntries(
                Object.entries(headers).map(([name, value]) => [name, Array.isArray(value) ? value : [value]]),
            ),
        }) as unknown as IncomingMessage;
    assert.equal(visitorMethod(req({})), undefined);
    assert.equal(visitorMethod(req({ 'x-original-method': ' ' })), undefined);
    assert.deepEqual(visitorMethod(req({ 'x-original-method': 'post' })), { method: 'POST', via: 'original' });
    assert.deepEqual(visitorMethod(req({ 'x-forwarded-method': 'GET' })), { method: 'GET', via: 'forwarded' });
    // nginx's own header wins over one the visitor may have sent through it
    assert.deepEqual(visitorMethod(req({ 'x-original-method': 'GET', 'x-forwarded-method': 'POST' })), {
        method: 'GET',
        via: 'original',
    });

    assert.equal(isPrefetch({}), false);
    assert.equal(isPrefetch(NAVIGATION), false);
    assert.equal(isPrefetch({ 'sec-fetch-mode': 'cors' }), true);
    assert.equal(isPrefetch({ 'sec-purpose': 'prefetch' }), true);
    assert.equal(isPreviewOrPrefetch({ 'user-agent': BROWSER }), false);
    assert.equal(isPreviewOrPrefetch({ 'user-agent': 'Twitterbot/1.0' }), true);
    assert.equal(isPreviewOrPrefetch({ 'user-agent': 'Mozilla/5.0 (compatible; bingbot/2.0)' }), true);
    assert.equal(
        isPreviewOrPrefetch({ 'user-agent': 'Mozilla/5.0 (SMART-TV; Linux; Tizen 6.0) SamsungBrowser/4.0' }),
        false,
    );

    assert.equal(landingPath('/?abc'), '/');
    assert.equal(landingPath('/web/index.html?abc'), '/web/index.html');
    for (const odd of [
        '//evil.example/?abc',
        '/\\evil.example?abc',
        'https://evil.example/?abc',
        '/%0d%0aSet-Cookie:x',
        'nonsense',
    ]) {
        const path = landingPath(odd);
        assert.ok(
            path === '/' || (path.startsWith('/') && !path.startsWith('//') && !/[\r\n\\]/.test(path)),
            `${odd}: ${path}`,
        );
    }
    assert.equal(landingPath('//evil.example/?abc'), '/');
    assert.equal(landingPath('https://evil.example/x?abc'), '/x');
});
