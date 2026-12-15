import assert from 'node:assert/strict';
import type { IncomingMessage } from 'node:http';
import { test } from 'node:test';
import type { AppResponse } from '../lib/context.ts';
import { i18n, LOCALES } from '../lib/i18n.ts';
import { isNetworkGateway } from '../lib/private_ip.ts';
import { observe, probeChecks, requestProblems, PROBE_TTL_MS } from '../lib/probes.ts';
import { StructLogger } from '../lib/structLogger.ts';
import { GATEWAY_WARNING_EVERY_MS, verifyForwardedIP } from '../middleware/verify_forwarded_ip.ts';
import { KEY_LIST_ONE, login, startApp } from './helpers.ts';

// Visitors hidden behind the gateway of the proxy's own Docker network
// (docs/proxy-setup.md, "Docker and IPv6"), and logins from private addresses.

const captureLogs = async (action: () => unknown): Promise<string[]> => {
    const lines: string[] = [];
    const original = console.log;
    console.log = (line) => lines.push(String(line));
    try {
        await action();
    } finally {
        console.log = original;
    }
    return lines;
};

test('the gateway of the proxy’s own network is recognised, and nothing else is', () => {
    // Docker's default networks: the gateway is x.y.0.1
    assert.equal(isNetworkGateway('172.18.0.1', '172.18.0.5'), true);
    assert.equal(isNetworkGateway('172.17.0.1', '172.17.0.2'), true);
    assert.equal(isNetworkGateway('192.168.16.1', '192.168.16.3'), true);
    assert.equal(isNetworkGateway('10.5.3.1', '10.5.3.20'), true);
    assert.equal(isNetworkGateway('172.18.0.1', '172.18.1.5'), true, 'a /16 with many containers');
    // anything else
    assert.equal(isNetworkGateway('172.18.0.1', '172.19.0.5'), false, 'another network');
    assert.equal(isNetworkGateway('172.18.0.1', '172.18.0.1'), false, 'the proxy itself');
    assert.equal(isNetworkGateway('172.18.0.7', '172.18.0.5'), false, 'another container');
    assert.equal(isNetworkGateway('192.168.1.1', '192.168.2.5'), false);
    assert.equal(isNetworkGateway('81.2.69.1', '81.2.69.5'), false, 'a public address');
    assert.equal(isNetworkGateway('172.18.0.1', '127.0.0.1'), false);
    assert.equal(isNetworkGateway('172.18.0.1', undefined), false);
    assert.equal(isNetworkGateway('fd00::1', 'fd00::5'), false);
});

const fakeRequest = (forwarded: string, peer: string): IncomingMessage =>
    ({
        headersDistinct: { 'x-forwarded-for': [forwarded], 'x-original-uri': ['/'] },
        socket: { remoteAddress: peer },
    }) as unknown as IncomingMessage;

const deps = { now: () => 1_000_000, countryOf: () => undefined, canonicalName: undefined, isKnownSite: undefined };

test('Check setup fails a visitor address that is the gateway of the proxy’s network, in every language', () => {
    const seen = observe(fakeRequest('172.18.0.1', '::ffff:172.18.0.5'), 'jellyfin', deps);
    assert.equal(seen.gatewayOf, '172.18.0.5');
    const probe = {
        site: 'jellyfin',
        createdAt: 1_000_000,
        expiresAt: 1_000_000 + PROBE_TTL_MS,
        otherRequests: 0,
        seen,
    };
    for (const { tag: locale } of LOCALES) {
        const i = i18n(locale);
        const row = probeChecks(probe, 1_000_100, true, i).find((check) => check.id === 'visitor-address');
        assert.equal(row?.state, 'fail', locale);
        assert.ok(row.detail.includes('172.18.0.1') && row.detail.includes('172.18.0.5'), locale);
        assert.ok(row.detail.includes('Docker and IPv6'), locale);
        assert.equal(requestProblems(seen, i).length, 1, locale);
    }
    const en = i18n('en-GB');
    assert.deepEqual(requestProblems(seen, en), ["X-Forwarded-For was the gateway of the proxy's own network"]);
    // a device at home is still only the warning it was
    const home = observe(fakeRequest('172.18.0.7', '172.18.0.5'), 'jellyfin', deps);
    assert.equal(home.gatewayOf, undefined);
    assert.deepEqual(requestProblems(home, en), []);
});

test('the log warns about a gateway address once after a start, then at most once an hour', async () => {
    const clock = { now: 1_000_000 };
    const handler = verifyForwardedIP(() => clock.now);
    const once = async (forwarded: string, peer = '172.18.0.5') => {
        const res = {
            locals: {
                forwardedIP: forwarded,
                remoteIP: peer,
                logger: new StructLogger('info', () => 'now'),
            },
        } as unknown as AppResponse;
        await handler({} as unknown as IncomingMessage, res);
    };
    const warnings = async (action: () => Promise<void>) =>
        (await captureLogs(action)).filter((line) => line.includes('gateway of the proxy')).length;
    assert.equal(await warnings(() => once('172.18.0.1')), 1);
    assert.equal(await warnings(() => once('172.18.0.1')), 0);
    assert.equal(await warnings(() => once('81.2.69.160')), 0);
    clock.now += GATEWAY_WARNING_EVERY_MS - 1;
    assert.equal(await warnings(() => once('172.18.0.1')), 0);
    clock.now += 1;
    assert.equal(await warnings(() => once('::ffff:172.18.0.1', '::ffff:172.18.0.5')), 1);
});

test('a key login from a private address logs a warning; a public one does not', async (t) => {
    const R = await startApp(t, { logLevel: 'warn' });
    const lines = await captureLogs(async () => {
        await login(R, '192.168.1.20').expect(200);
        await login(R, '81.2.69.160').set('x-original-uri', `/?${KEY_LIST_ONE[1]}`).expect(200);
    });
    const warned = lines.filter((line) => line.includes('Logged in from a private address'));
    assert.equal(warned.length, 1);
    assert.match(warned[0] ?? '', /"level":"warn"/);
    assert.match(warned[0] ?? '', /"forwarded_ip":"192\.168\.1\.20"/);
    // without the key, as every log line
    for (const key of KEY_LIST_ONE) assert.ok(!lines.join('\n').includes(key));
});
