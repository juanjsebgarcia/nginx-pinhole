import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { ActivityLog, MAX_EVENTS, MAX_FAILURE_LINES } from '../lib/activity.ts';
import { parseRange } from '../lib/cidr.ts';
import { filePolicyProvider, parseConfig } from '../lib/policy.ts';
import { MAX_ACTIVITY_ROWS } from '../lib/store.ts';
import { parseInterval } from '../lib/time.ts';
import { ADMIN_AUTH, IPV4_ONE, login, queryDatabase, startApp, tempDir, visit } from './helpers.ts';

// Failures cost an attacker nothing. However many arrive, from however many
// addresses, they must not push the events that matter (logins, kicks,
// invites, alerts) out of the Activity page or the database.

const START = Date.UTC(2030, 5, 15, 12);
const KEY = 'mums-secret-key-0123456789';

test('failures from one address, IPv6 by /64, are one line while they keep coming', () => {
    const clock = { now: START };
    const log = new ActivityLog(() => clock.now);
    for (let i = 0; i < 50; i++) {
        log.add({ kind: 'admin_login_failed', ip: `2001:db8:0:1::${(i % 7) + 1}` });
        log.add({ kind: 'admin_login_failed', ip: '192.0.2.1' });
        clock.now += 30_000;
    }
    // two lines, alternating addresses and all: the line rolls on while the failures keep coming
    assert.equal(log.size, 2);
    assert.deepEqual(
        log.recent().map((event) => event.count),
        [50, 50],
    );
    // a pause longer than a minute starts a new line
    clock.now += 61_000;
    log.add({ kind: 'admin_login_failed', ip: '192.0.2.1' });
    assert.equal(log.size, 3);
    assert.equal(log.recent()[0]?.count, 1);
});

test('beyond a few new lines a minute, failures from further addresses go on one summary line', () => {
    const clock = { now: START };
    const log = new ActivityLog(() => clock.now);
    log.add({ kind: 'login', site: 'a', ip: IPV4_ONE, label: 'Mum' });
    for (let i = 0; i < 1000; i++) {
        log.add({ kind: 'failed_attempt', site: 'a', ip: `198.51.${i >> 8}.${i & 255}` });
        log.add({ kind: 'admin_login_failed', ip: `203.0.${i >> 8}.${i & 255}`, country: 'XX' });
    }
    const lines = log.recent();
    // the login, MAX_FAILURE_LINES lines of either kind with an address, and one summary of each
    assert.equal(lines.length, 1 + MAX_FAILURE_LINES + 2);
    const summaries = lines.filter((event) => event.ip === undefined);
    assert.deepEqual(summaries.map((event) => [event.kind, event.count]).sort(), [
        ['admin_login_failed', 1000 - Math.ceil(MAX_FAILURE_LINES / 2)],
        ['failed_attempt', 1000 - Math.floor(MAX_FAILURE_LINES / 2)],
    ]);
    assert.ok(summaries.every((event) => event.country === undefined));
    // a minute later new addresses get lines of their own again
    clock.now += 61_000;
    log.add({ kind: 'failed_attempt', site: 'a', ip: '192.0.2.77' });
    assert.equal(log.recent()[0]?.ip, '192.0.2.77');
});

test('a full feed drops failures first: a flood never pushes out a login, kick, invite or alert', () => {
    const clock = { now: START };
    const log = new ActivityLog(() => clock.now);
    log.add({ kind: 'login', site: 'a', ip: IPV4_ONE, label: 'Mum' });
    log.add({ kind: 'kick', site: 'a', ip: IPV4_ONE });
    log.add({ kind: 'invite_created', site: 'a', label: 'Guest' });
    log.add({ kind: 'admin_lockout', ip: '192.0.2.1' });
    // a long flood, a new minute at a time so that every minute brings new lines
    for (let minute = 0; minute < 100; minute++) {
        for (let i = 0; i < 200; i++) log.add({ kind: 'admin_login_failed', ip: `10.${minute}.${i}.1` });
        clock.now += 61_000;
    }
    assert.equal(log.size, MAX_EVENTS);
    const kinds = log.recent().map((event) => event.kind);
    for (const kind of ['login', 'kick', 'invite_created', 'admin_lockout'] as const) {
        assert.ok(kinds.includes(kind), `${kind} was pushed out`);
    }
    // the failures that are kept are the newest
    assert.equal(log.recent()[0]?.kind, 'admin_login_failed');
    assert.equal(log.recent()[0]?.ip, undefined);
});

// (the reviewer's version alternated 127.0.0.1 and ::1; the alternation is
// covered above, as the test servers listen on 127.0.0.1 only)
test('over HTTP: wrong admin passwords, dropped at once, are one line in the feed', async (t) => {
    const R = await startApp(t);
    await login(R, IPV4_ONE).expect(200);
    const before =
        (await R.admin.get('/admin/activity').set('authorization', ADMIN_AUTH).expect(200)).text.match(
            /<li class="sev-/g,
        )?.length ?? 0;
    assert.ok(before >= 1, 'the login is not in the feed');
    const port = R.admin.port;
    const send = (host: string) =>
        new Promise<void>((resolve) => {
            const req = http.request(
                {
                    host,
                    port,
                    path: '/admin/',
                    headers: { authorization: 'Basic ' + Buffer.from('admin:x').toString('base64') },
                },
                (res) => {
                    res.resume();
                    res.on('end', resolve);
                },
            );
            req.setTimeout(20, () => {
                req.destroy();
                resolve();
            });
            req.on('error', () => {
                resolve();
            });
            req.end();
        });
    // as many as fit before the delays begin
    for (let i = 0; i < 9; i++) await send('127.0.0.1');
    const html = (await R.admin.get('/admin/activity').set('authorization', ADMIN_AUTH).expect(200)).text;
    assert.equal(html.match(/<li class="sev-/g)?.length, before + 1);
    assert.match(html, /\(9 times\)/);
    assert.match(html, /logged in/);
});

test('the database trims failures first too, and loads the feed with the others first', async (t) => {
    const file = path.join(tempDir(t), 'state.db');
    const clock = { now: START };
    const policy = () =>
        filePolicyProvider(
            parseConfig(
                JSON.stringify({ services: { default: { keys: [{ label: 'Mum', key: KEY }] } } }),
                parseInterval,
                parseRange,
            ).sites,
        );
    const first = await startApp(t, { policy: policy(), now: () => clock.now, stateFile: file });
    await visit(first, '/verify', IPV4_ONE, `/?${KEY}`).expect(200);
    first.app.persistence.flush();
    // a database at its cap, the login among a sea of failures, and a few
    // hundred more failures since, each in a minute of its own
    const db = new DatabaseSync(file);
    const add = db.prepare(
        "INSERT INTO activity (at, kind, severity, ip, count) VALUES (?, 'admin_login_failed', 'warning', ?, 1)",
    );
    db.exec('BEGIN');
    for (let i = 0; i < MAX_ACTIVITY_ROWS - 1; i++) add.run(START + i, `10.0.${(i >> 8) & 255}.${i & 255}`);
    db.exec('COMMIT');
    db.close();
    first.app.persistence.stop();

    const second = await startApp(t, { policy: policy(), now: () => clock.now, stateFile: file });
    // the login is in the feed although 49 999 failures are newer
    assert.match(
        (await second.admin.get('/admin/activity').set('authorization', ADMIN_AUTH).expect(200)).text,
        /logged in/,
    );
    for (let i = 0; i < 1500; i++) {
        clock.now += 61_000;
        await visit(second, '/verify', `192.0.${i >> 8}.${i & 255}`, '/?a-wrong-guess-that-is-long-enough').expect(403);
        if (i % 100 === 0) second.app.persistence.flush();
    }
    second.app.persistence.flush();
    const rows = Number(queryDatabase(file, 'SELECT COUNT(*) AS n FROM activity')[0]?.['n']);
    assert.ok(rows <= MAX_ACTIVITY_ROWS, `${rows} rows`);
    assert.equal(queryDatabase(file, "SELECT COUNT(*) AS n FROM activity WHERE kind = 'login'")[0]?.['n'], 1);
});

test('the Activity page words the summary line without an address', async (t) => {
    const R = await startApp(t);
    for (let i = 0; i < MAX_FAILURE_LINES + 5; i++) {
        await visit(R, '/verify', `198.51.100.${i}`, '/?WrongKey1').set('x-nipw-key', 'GoodKey1').expect(403);
    }
    const html = (await R.admin.get('/admin/activity').set('authorization', ADMIN_AUTH).expect(200)).text;
    assert.match(html, /Wrong keys or codes were tried on default from many addresses <span class="muted">\(5 times\)/);
    assert.equal(html.match(/A wrong key or code was tried/g)?.length, MAX_FAILURE_LINES);
});
