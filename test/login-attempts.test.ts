import { test } from 'node:test';
import assert from 'node:assert/strict';
import { FAILURE_LIMIT, noAlerts } from '../lib/alerts.ts';
import { parseRange } from '../lib/cidr.ts';
import { SERVICE_BACKOFF_AFTER, SERVICE_SPACING_MS } from '../lib/guesses.ts';
import { MIN_ATTEMPT_LENGTH, logoutAllowed, notAnAttempt, opensPage } from '../lib/login_attempt.ts';
import { filePolicyProvider, parseConfig } from '../lib/policy.ts';
import type { Policy } from '../lib/policy.ts';
import { parseInterval } from '../lib/time.ts';
import { startApp } from './helpers.ts';

// Which queries are attempts to log in (lib/login_attempt.ts,
// docs/how-it-works.md "What counts as a wrong key"), and ?LOGOUT from
// another site.

const KEY = 'k7Qm2xVb9Lp4Rt8Zw3Nc';
const OTHER_KEY = 'p2Vx8Kq4Mz7Rb3Lw9Tn';
const HOUSE = '81.2.69.160';
const MINUTE = 60 * 1000;

// what browsers send
const PAGE = { 'sec-fetch-site': 'none', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' };
const LINK_ELSEWHERE = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' };
const LINK_SAME_SITE = { 'sec-fetch-site': 'same-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'document' };
const IMAGE_ELSEWHERE = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'no-cors', 'sec-fetch-dest': 'image' };
const FETCH_SAME_ORIGIN = { 'sec-fetch-site': 'same-origin', 'sec-fetch-mode': 'cors', 'sec-fetch-dest': 'empty' };
const FRAME_ELSEWHERE = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'sec-fetch-dest': 'iframe' };

const config = (services: Record<string, unknown>) =>
    filePolicyProvider(parseConfig(JSON.stringify({ services }), parseInterval, parseRange).sites);

const rig = async (t: Parameters<typeof startApp>[0], services: Record<string, unknown> = {}) => {
    const clock = { now: Date.UTC(2030, 0, 1, 12) };
    const failures: string[] = [];
    const alerts = {
        ...noAlerts(),
        failure: (ip: string) => {
            failures.push(ip);
        },
    };
    const R = await startApp(t, {
        policy: config({ media: { keys: [KEY, OTHER_KEY], slidingTimeout: '5m', keyIsolation: false }, ...services }),
        alerts,
        now: () => clock.now,
    });
    const ask = (ip: string, uri: string, headers: Record<string, string> = {}, site = 'media') => {
        const call = R.get(`/verify?${site}`).set('x-forwarded-for', ip).set('x-original-uri', uri);
        for (const [name, value] of Object.entries(headers)) call.set(name, value);
        return call;
    };
    return { R, clock, failures, ask };
};

const policyWith = (keys: string[]): Policy =>
    config({ s: { keys } }).lookup?.('s') ??
    (() => {
        throw new Error('no policy');
    })();

test('the shape of a login: KEY or KEY:CODE, long enough, without the separators of an app query', () => {
    const policy = policyWith([KEY]);
    const judge = (query: string, headers: Record<string, string> = {}) => {
        const [, key = '', code = ''] = /^([^:]*)(?::([^:]+))?/.exec(query) ?? [];
        return notAnAttempt(query, key, code, policy, headers);
    };
    // attempts
    assert.equal(judge(KEY), null);
    assert.equal(judge('x'.repeat(MIN_ATTEMPT_LENGTH)), null);
    assert.equal(judge(`${KEY}:123456`), null);
    assert.equal(judge(':123456'), null, 'a code alone');
    assert.equal(judge(':x'), null, 'a code alone, however odd');
    assert.equal(judge('A'.repeat(43)), null, 'an invite token');
    assert.equal(judge(KEY, PAGE), null);
    assert.equal(judge(KEY, LINK_ELSEWHERE), null, 'a link in webmail is a page like any other');
    // nothing presented
    assert.equal(judge(''), null);
    // app queries
    assert.equal(judge('SortBy=Name&Limit=50'), 'shape');
    assert.equal(judge('SortBy=SortNameXXXXXXXXXXXX'), 'shape');
    assert.equal(judge('aaaaaaaaaaaaaaaaaaaa&b'), 'shape');
    assert.equal(judge('1699999999'), 'shape', 'a cache buster');
    assert.equal(judge('x'.repeat(MIN_ATTEMPT_LENGTH - 1)), 'shape');
    assert.equal(judge(`${KEY}:1:2`), 'shape');
    // requests that do not open a page
    assert.equal(judge(KEY, IMAGE_ELSEWHERE), 'not-a-page');
    assert.equal(judge(KEY, FETCH_SAME_ORIGIN), 'not-a-page');
    assert.equal(judge(KEY, FRAME_ELSEWHERE), 'not-a-page');
});

test('every key of a service is an attempt, whatever characters and length it has', () => {
    for (const key of ['short', 'with=equals-0000', 'with&amp-0000000', 'padded-base64-000==']) {
        const policy = policyWith([key, KEY]);
        assert.equal(notAnAttempt(key, key, '', policy, {}), null, key);
        assert.equal(notAnAttempt(`${key}:123456`, key, '123456', policy, PAGE), null, key);
    }
    // the shortest key sets the bar, never above MIN_ATTEMPT_LENGTH
    assert.equal(notAnAttempt('abcde', 'abcde', '', policyWith(['short', KEY]), {}), null);
    assert.equal(notAnAttempt('abcd', 'abcd', '', policyWith(['short', KEY]), {}), 'shape');
});

test('Fetch Metadata: what opens a page, and what may log out', () => {
    assert.equal(opensPage({}), true, 'no Fetch Metadata: an app, curl or an old browser');
    assert.equal(opensPage(PAGE), true);
    assert.equal(opensPage({ 'sec-fetch-mode': 'navigate' }), true);
    assert.equal(opensPage(IMAGE_ELSEWHERE), false);
    assert.equal(opensPage({ 'sec-fetch-dest': 'script' }), false);
    assert.equal(opensPage(FRAME_ELSEWHERE), false);
    assert.equal(logoutAllowed({}), true);
    assert.equal(logoutAllowed(PAGE), true);
    assert.equal(logoutAllowed({ ...PAGE, 'sec-fetch-site': 'same-origin' }), true);
    assert.equal(logoutAllowed(LINK_SAME_SITE), true, "a dashboard on the owner's own domain");
    assert.equal(logoutAllowed(LINK_ELSEWHERE), false);
    assert.equal(logoutAllowed(IMAGE_ELSEWHERE), false);
    assert.equal(logoutAllowed({ ...IMAGE_ELSEWHERE, 'sec-fetch-site': 'same-origin' }), false);
    assert.equal(logoutAllowed(FETCH_SAME_ORIGIN), false);
});

test("a household's own app queries after a timeout are plain visits: never counted, never a lockout", async (t) => {
    const { clock, failures, ask } = await rig(t);
    await ask(HOUSE, `/?${KEY}`).expect(200);
    await ask(HOUSE, '/Items?SortBy=Name').expect(200);
    // idle for longer than the sliding timeout; the TV wakes up first
    clock.now += 6 * MINUTE;
    for (let i = 0; i < 3 * FAILURE_LIMIT; i++) {
        await ask(HOUSE, `/Users/abc/Items?Limit=${i}&Fields=x`).expect(403);
        await ask(HOUSE, `/web/main.js?${1_700_000_000 + i}`).expect(403);
        await ask(HOUSE, `/Items?ParentId=${'a'.repeat(32)}`).expect(403);
    }
    assert.deepEqual(failures, []);
    // the owner opens the right link: let in at once
    await ask(HOUSE, `/?${KEY}`).expect(200);
    await ask(HOUSE, '/Items?SortBy=Name').expect(200);
});

test('a query that is not an attempt can never match a key either', async (t) => {
    const { failures, ask } = await rig(t);
    // the right key, sent by something that does not open a page
    await ask(HOUSE, `/?${KEY}`, IMAGE_ELSEWHERE).expect(403);
    await ask(HOUSE, `/?${KEY}`, FETCH_SAME_ORIGIN).expect(403);
    // so headers chosen by a guesser buy nothing: unlimited, but never right
    for (let i = 0; i < 3 * FAILURE_LIMIT; i++) await ask(HOUSE, `/?${KEY}`, IMAGE_ELSEWHERE).expect(403);
    assert.deepEqual(failures, []);
    // and a key opened as a page still works
    await ask(HOUSE, `/?${KEY}`, PAGE).expect(200);
});

test('wrong keys opened as pages still count and lock out, from any site and from apps', async (t) => {
    const { failures, ask } = await rig(t);
    for (let i = 0; i < FAILURE_LIMIT; i++) {
        const headers = [{}, PAGE, LINK_ELSEWHERE][i % 3] ?? {};
        await ask(HOUSE, `/?wrong-key-0000000-${i}`, headers).expect(403);
    }
    assert.equal(failures.length, FAILURE_LIMIT);
    await ask(HOUSE, `/?${KEY}`).expect(403);
});

test('?LOGOUT from another site, or not as a page, is ignored and counts for nothing', async (t) => {
    const { failures, ask } = await rig(t);
    await ask(HOUSE, `/?${KEY}`).expect(200);
    for (const headers of [IMAGE_ELSEWHERE, LINK_ELSEWHERE, FRAME_ELSEWHERE, FETCH_SAME_ORIGIN]) {
        // a plain visit of an admitted address
        await ask(HOUSE, '/?LOGOUT', headers).expect(200);
        await ask(HOUSE, '/').expect(200);
    }
    // and junk from the same page cannot lock the household out
    for (let i = 0; i < 2 * FAILURE_LIMIT; i++) await ask(HOUSE, `/x.png?junk${i}`, IMAGE_ELSEWHERE).expect(200);
    assert.deepEqual(failures, []);
    // opened from the owner's own domain, or directly, it logs out
    await ask(HOUSE, '/?LOGOUT', LINK_SAME_SITE).expect(403);
    await ask(HOUSE, '/').expect(403);
    await ask(HOUSE, `/?${KEY}`).expect(200);
    await ask(HOUSE, '/?logout', PAGE).expect(403);
    await ask(HOUSE, '/').expect(403);
    await ask(HOUSE, `/?${KEY}`).expect(200);
    // an app or an old browser sends no Fetch Metadata: taken at its word
    await ask(HOUSE, '/?LOGOUT').expect(403);
    await ask(HOUSE, '/').expect(403);
});

test('a code without a key is counted, and cannot hold a backing-off service', async (t) => {
    const { failures, ask, clock } = await rig(t);
    await ask(HOUSE, '/?:x').expect(403);
    await ask(HOUSE, '/?:123456').expect(403);
    assert.equal(failures.length, 2);

    // put the service into its back-off from many addresses
    for (let a = 0; a * FAILURE_LIMIT < SERVICE_BACKOFF_AFTER; a++) {
        for (let i = 0; i < FAILURE_LIMIT; i++) await ask(`45.${a}.0.1`, `/?wrong-key-0000000-${i}`).expect(403);
    }
    // One address keeps asking with `?:x`. Each turn it takes is counted, so
    // after FAILURE_LIMIT turns (one every SERVICE_SPACING_MS) it is locked out
    // and takes no more of them: from then on the owner gets in every time.
    const owner: number[] = [];
    for (let second = 0; second < 120; second++) {
        for (let k = 0; k < 4; k++) {
            await ask('45.99.0.1', '/?:x').expect(403);
            clock.now += 250;
        }
        if (second % 10 === 0) owner.push((await ask(`81.2.69.${second}`, `/?${KEY}`)).status);
    }
    const lockedOutBy = (FAILURE_LIMIT * SERVICE_SPACING_MS) / 1000;
    assert.deepEqual(
        owner.filter((_, i) => i * 10 > lockedOutBy),
        owner.filter((_, i) => i * 10 > lockedOutBy).map(() => 200),
    );
});

test('a TOTP-only service: app queries are not wrong codes', async (t) => {
    const { failures, ask } = await rig(t, { codes: { totp: ['MFRGGZDFMZTWQ2LK'] } });
    for (let i = 0; i < 2 * FAILURE_LIMIT; i++) await ask(HOUSE, `/api?x=${i}`, {}, 'codes').expect(403);
    assert.deepEqual(failures, []);
    await ask(HOUSE, '/?:000000', {}, 'codes');
    assert.equal(failures.length, 1);
});
