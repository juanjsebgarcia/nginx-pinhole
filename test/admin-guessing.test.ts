import { test } from 'node:test';
import assert from 'node:assert/strict';
import type { IncomingMessage } from 'node:http';
import { ActivityLog } from '../lib/activity.ts';
import { noAlerts } from '../lib/alerts.ts';
import type { Alerter } from '../lib/alerts.ts';
import { ADMIN_MAX_CONNECTIONS, createApp } from '../lib/app.ts';
import { parseRange } from '../lib/cidr.ts';
import { weakPasswordReason } from '../lib/passwords.ts';
import { readSettings } from '../lib/settings.ts';
import { parseInterval } from '../lib/time.ts';
import type { AppResponse } from '../lib/context.ts';
import { StructLogger } from '../lib/structLogger.ts';
import { tokenChecker } from '../lib/tokens.ts';
import {
    AdminGuard,
    GLOBAL_DELAY_MS,
    GLOBAL_SLOW_AFTER,
    MAX_DELAY_MS,
    MAX_WAITING,
    MAX_WAITING_PER_ADDRESS,
    adminAuth,
} from '../middleware/admin_auth.ts';
import { ADMIN_AUTH, ADMIN_PASSWORD, LEGACY_HEADERS, clientFor, closeServer, portOf, startApp } from './helpers.ts';

// Guessing the admin password: the delays come before the password is
// checked, so that giving up on slow answers teaches a guesser nothing, and
// only a few guesses per address can wait at once. The owner, at an address
// that has not been guessing, is never held up.

const WRONG = 'Basic ' + Buffer.from('admin:not the password').toString('base64');
const MINUTE = 60 * 1000;

// A wait the test ends by hand, and the list of what is waiting.
const manualWait = () => {
    const waiting: { ms: number; done: () => void }[] = [];
    const wait = (ms: number) =>
        new Promise<void>((resolve) => {
            waiting.push({ ms, done: resolve });
        });
    return { wait, waiting };
};

// One request through the middleware, without a server. `checked` counts the
// passwords that were looked at.
const rig = (clock = { now: Date.UTC(2030, 0, 1) }) => {
    const { wait, waiting } = manualWait();
    const guard = new AdminGuard(() => clock.now, wait);
    const activity = new ActivityLog(() => clock.now);
    const alerts: string[] = [];
    const alerter: Alerter = {
        ...noAlerts(),
        adminLockout: (ip) => {
            alerts.push(ip);
        },
    };
    const check = tokenChecker(ADMIN_PASSWORD);
    let checked = 0;
    const handler = adminAuth(
        (given) => {
            checked++;
            return check(given);
        },
        guard,
        activity,
    );
    const request = (authorization: string, ip: string) => {
        const headers = new Map<string, string>();
        const res = {
            statusCode: 200,
            ended: false,
            body: '',
            locals: { logger: new StructLogger('crit', () => ''), alerts: alerter },
            setHeader: (name: string, value: string) => headers.set(name.toLowerCase(), value),
            end(body = '') {
                this.ended = true;
                this.body = body;
            },
        };
        const req = { headers: { authorization }, socket: { remoteAddress: ip } };
        const done = Promise.resolve(handler(req as unknown as IncomingMessage, res as unknown as AppResponse)).then(
            () => ({
                // a request let through leaves the response open for the page
                status: res.ended ? res.statusCode : 'through',
                retryAfter: headers.get('retry-after'),
            }),
        );
        return done;
    };
    return { guard, waiting, activity, alerts, request, clock, checked: () => checked };
};

test('the guard: no failures, no delay; after ten, 1 s doubling to 30 s; IPv6 by /64 and wider prefixes', () => {
    const clock = { now: Date.UTC(2030, 0, 1) };
    const guard = new AdminGuard(() => clock.now);
    const delays: number[] = [];
    for (let i = 0; i < 17; i++) {
        delays.push(guard.delayFor('192.0.2.1'));
        guard.fail('192.0.2.1');
    }
    assert.deepEqual(delays, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1000, 2000, 4000, 8000, 16000, MAX_DELAY_MS, MAX_DELAY_MS]);
    // another address is not affected
    assert.equal(guard.delayFor('192.0.2.2'), 0);
    // one alert per address, at the tenth
    const alerts = Array.from({ length: 12 }, () => guard.fail('192.0.2.3'));
    assert.deepEqual(alerts.map((a, i) => (a ? i + 1 : 0)).filter(Boolean), [10]);

    // IPv6 is counted by /64
    for (let i = 0; i < 10; i++) guard.fail(`2001:db8:1:2::${i + 1}`);
    assert.equal(guard.delayFor('2001:db8:1:2::ffff'), 1000);
    assert.equal(guard.delayFor('2001:db8:1:3::1'), 0);
    // and a /56 from which 3 of its /64s have failed is delayed as a whole,
    // its fresh /64s too; the next /56 is not
    for (const net of ['3', '4']) for (let i = 0; i < 10; i++) guard.fail(`2001:db8:1:${net}::${i + 1}`);
    assert.equal(guard.delayFor('2001:db8:1:5::1'), 1000);
    assert.equal(guard.delayFor('2001:db8:1:105::1'), 0);

    // the window ends: a fresh count
    clock.now += 11 * MINUTE;
    assert.equal(guard.delayFor('192.0.2.1'), 0);
});

test('the guard: once everyone together has failed often, an address that has failed waits; a fresh one does not', () => {
    const clock = { now: Date.UTC(2030, 0, 1) };
    const guard = new AdminGuard(() => clock.now);
    guard.fail('203.0.113.9');
    assert.equal(guard.delayFor('203.0.113.9'), 0);
    for (let i = 0; i < GLOBAL_SLOW_AFTER; i++) guard.fail(`198.51.${Math.floor(i / 250)}.${i % 250}`);
    assert.equal(guard.delayFor('203.0.113.9'), GLOBAL_DELAY_MS);
    assert.equal(guard.delayFor('203.0.113.10'), 0);
});

test('the guard: a table full of failing addresses delays new ones a little, instead of forgetting the old', () => {
    const clock = { now: Date.UTC(2030, 0, 1) };
    const guard = new AdminGuard(() => clock.now);
    for (let i = 0; i < 15; i++) guard.fail('192.0.2.1');
    for (let i = 0; guard.delayFor('10.255.255.255') === 0 && i < 100_000; i++) {
        guard.fail(`10.${(i >> 16) & 255}.${(i >> 8) & 255}.${i & 255}`);
    }
    // the delayed address is remembered
    assert.equal(guard.delayFor('192.0.2.1'), MAX_DELAY_MS);
    // and an address that cannot be counted waits the global delay, no more
    assert.equal(guard.delayFor('10.255.255.255'), GLOBAL_DELAY_MS);
});

test('the guard: only a few passwords per address, and a few dozen in all, may wait at once', () => {
    const guard = new AdminGuard(() => 0);
    for (let i = 0; i < MAX_WAITING_PER_ADDRESS; i++) assert.ok(guard.enter('192.0.2.1'));
    assert.ok(!guard.enter('192.0.2.1'));
    // IPv6 by /64
    for (let i = 0; i < MAX_WAITING_PER_ADDRESS; i++) assert.ok(guard.enter(`2001:db8::${i + 1}`));
    assert.ok(!guard.enter('2001:db8::ffff'));
    guard.leave('192.0.2.1');
    assert.ok(guard.enter('192.0.2.1'));
    for (let i = guard.waiting; i < MAX_WAITING; i++) assert.ok(guard.enter(`198.51.100.${i}`));
    assert.ok(!guard.enter('203.0.113.1'));
    assert.equal(guard.waiting, MAX_WAITING);
});

test('a delayed address waits before its password is checked, the right one included', async () => {
    const R = rig();
    for (let i = 0; i < 10; i++) assert.equal((await R.request(WRONG, '192.0.2.1')).status, 401);
    assert.equal(R.waiting.length, 0, 'the first ten waited');
    assert.equal(R.alerts.length, 1);

    const before = R.checked();
    const right = R.request(ADMIN_AUTH, '192.0.2.1');
    await Promise.resolve();
    assert.equal(R.waiting.length, 1);
    assert.equal(R.waiting.at(0)?.ms, 1000);
    assert.equal(R.checked(), before, 'the password was looked at before the delay');
    R.waiting.shift()?.done();
    assert.equal((await right).status, 'through');
    assert.equal(R.checked(), before + 1);

    // a wrong one waits just as long, and only then counts
    const wrong = R.request(WRONG, '192.0.2.1');
    await Promise.resolve();
    assert.equal(R.waiting.at(0)?.ms, 1000);
    R.waiting.shift()?.done();
    assert.equal((await wrong).status, 401);
    const next = R.request(WRONG, '192.0.2.1');
    await Promise.resolve();
    assert.equal(R.waiting.at(0)?.ms, 2000);
    R.waiting.shift()?.done();
    await next;
});

test('the owner at an address without failures is checked at once, while a guesser elsewhere waits', async () => {
    const R = rig();
    for (let i = 0; i < 12; i++) {
        const answer = R.request(WRONG, '192.0.2.1');
        await Promise.resolve();
        R.waiting.shift()?.done();
        await answer;
    }
    assert.equal((await R.request(ADMIN_AUTH, '192.0.2.200')).status, 'through');
    assert.equal(R.waiting.length, 0);
});

test('more waiting passwords than allowed from one address are answered 429 at once, unchecked', async () => {
    const R = rig();
    for (let i = 0; i < 10; i++) await R.request(WRONG, '192.0.2.1');
    const held = [R.request(ADMIN_AUTH, '192.0.2.1'), R.request(WRONG, '192.0.2.1')];
    await Promise.resolve();
    const checked = R.checked();
    const extra = await R.request(ADMIN_AUTH, '192.0.2.1');
    assert.equal(extra.status, 429);
    assert.equal(extra.retryAfter, '1');
    assert.equal(R.checked(), checked, 'the refused password was looked at');
    // the refusal is no failure: nothing more is counted for it
    assert.equal(R.activity.recent()[0]?.count, 10);
    for (const each of R.waiting.splice(0)) each.done();
    assert.deepEqual(
        (await Promise.all(held)).map((answer) => answer.status),
        ['through', 401],
    );
    // a place is free again
    const again = R.request(WRONG, '192.0.2.1');
    await Promise.resolve();
    assert.equal(R.waiting.length, 1);
    R.waiting.shift()?.done();
    assert.equal((await again).status, 401);
});

test('with a real server: the right password from a delayed address is as slow as a wrong one', async (t) => {
    const R = await startApp(t);
    const timed = async (auth: string): Promise<{ ms: number; status: number }> => {
        const started = Date.now();
        const res = await R.admin.get('/admin/').set('authorization', auth);
        return { ms: Date.now() - started, status: res.status };
    };
    // the first ten are answered at once
    for (let i = 0; i < 10; i++) {
        const answer = await timed(WRONG);
        assert.equal(answer.status, 401);
        assert.ok(answer.ms < 500, `wrong password ${i + 1} took ${answer.ms} ms`);
    }
    // then the right one waits too: there is nothing to learn from timing
    const right = await timed(ADMIN_AUTH);
    assert.equal(right.status, 200);
    assert.ok(right.ms >= 950, `the right password was answered after ${right.ms} ms`);
    // three at once: two wait, the third is refused at once
    const started = Date.now();
    const answers = await Promise.all([timed(WRONG), timed(WRONG), timed(WRONG)]);
    assert.deepEqual(answers.map((a) => a.status).sort(), [401, 401, 429]);
    const refused = answers.find((a) => a.status === 429);
    assert.ok(refused && refused.ms < 500, 'the 429 was not immediate');
    assert.ok(Date.now() - started >= 950);
    // the admin port holds a bounded number of connections
    assert.equal(R.adminServer.maxConnections, ADMIN_MAX_CONNECTIONS);
    assert.ok(ADMIN_MAX_CONNECTIONS > MAX_WAITING);
});

// ---- the password itself ----

const adminEnv = (password: string, more: Record<string, string> = {}) =>
    readSettings(
        { LEGACY_HEADERS: 'true', ADMIN_PORT: '3001', ADMIN_PASSWORD: password, ...more },
        () => '',
        parseInterval,
        parseRange,
    );

test('ADMIN_PASSWORD: spaces at either end do not count towards the 12 characters', () => {
    for (const password of [' '.repeat(12), ' '.repeat(40), '\t'.repeat(12), `   abcdefgh2   `]) {
        assert.throws(
            () => adminEnv(password),
            /^Error: ADMIN_PASSWORD must be at least 12 characters, not counting spaces/,
        );
    }
    // spaces inside count, and the password is used as it was given
    assert.equal(adminEnv(` ${ADMIN_PASSWORD} `).admin?.password, ` ${ADMIN_PASSWORD} `);
});

test('ADMIN_PASSWORD: common passwords and simple patterns are refused', () => {
    const weak = [
        'password1234',
        'Password1234',
        'administrator',
        'correct horse battery staple',
        'aaaaaaaaaaaa',
        'abababababab',
        'abcdefghijkl',
        'ABCDEFGHIJKLMNOP',
        '123456789012',
        '210987654321',
        'qwertyuiopas',
        'nginx-pinhole',
    ];
    for (const password of weak) {
        assert.ok(weakPasswordReason(password), `accepted: ${password}`);
        assert.throws(() => adminEnv(password), /^Error: ADMIN_PASSWORD is too easy to guess: /, password);
    }
    for (const password of [ADMIN_PASSWORD, 'Tr0ub4dor&3xyz', 'a-long-enough-password', 'kV3n9-pQ2x7-Lm4c']) {
        assert.equal(weakPasswordReason(password), undefined, password);
        assert.doesNotThrow(() => adminEnv(password));
    }
});

// ---- ADMIN_HOSTNAMES ----

test('ADMIN_HOSTNAMES: off by default; names and addresses, compared without case, port or final dot', () => {
    assert.equal(adminEnv(ADMIN_PASSWORD).admin?.hostnames, null);
    assert.deepEqual(
        adminEnv(ADMIN_PASSWORD, { ADMIN_HOSTNAMES: ' Pinhole.LAN. , 192.168.1.10,[2001:DB8::1], ' }).admin?.hostnames,
        ['pinhole.lan', '192.168.1.10', '2001:db8::1'],
    );
    for (const bad of ['pinhole.lan:3001', 'http://pinhole.lan', 'two words', 'a_b.lan']) {
        assert.throws(
            () => adminEnv(ADMIN_PASSWORD, { ADMIN_HOSTNAMES: bad }),
            /^Error: ADMIN_HOSTNAMES: .* is not a host name or an IP address/,
            bad,
        );
    }
});

test('ADMIN_HOSTNAMES: the admin port answers other Host names with 421, before any password prompt', async (t) => {
    const app = createApp(
        'crit',
        LEGACY_HEADERS,
        ADMIN_PASSWORD,
        Date.now,
        undefined,
        undefined,
        undefined,
        undefined,
        {},
        undefined,
        undefined,
        ['pinhole.lan', '127.0.0.1', '::1'],
    );
    const admin = app.admin;
    assert.ok(admin);
    admin.server.listen(0, '127.0.0.1');
    t.after(() => {
        app.persistence.stop();
        return closeServer(admin.server);
    });
    await new Promise((resolve) => admin.server.once('listening', resolve));
    const client = clientFor(portOf(admin.server));
    const port = portOf(admin.server);
    for (const host of ['pinhole.lan', `PINHOLE.lan.:${port}`, `127.0.0.1:${port}`, `[::1]:${port}`]) {
        await client.get('/admin/').set('host', host).set('authorization', ADMIN_AUTH).expect(200);
    }
    for (const host of ['evil.example', `evil.example:${port}`, `pinhole.lan.evil.example`, `[::2]:${port}`]) {
        const res = await client.get('/admin/').set('host', host).set('authorization', ADMIN_AUTH).expect(421);
        assert.equal(res.headers['www-authenticate'], undefined, host);
    }
});
