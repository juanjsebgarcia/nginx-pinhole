import { test } from 'node:test';
import type { TestContext } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { parseRange } from '../lib/cidr.ts';
import { History } from '../lib/history.ts';
import { filePolicyProvider, parseConfig } from '../lib/policy.ts';
import { parseInterval } from '../lib/time.ts';
import { MAX_MESSAGE_BYTES, MAX_TOTAL, TrafficCounter, parseTrafficMessage } from '../lib/traffic.ts';
import { ADMIN_AUTH, IPV4_ONE, queryDatabase, startApp, tempDir, visit } from './helpers.ts';

// Traffic numbers arrive over UDP and can be forged. However large they are,
// they must never make the state database unreadable at the next start.

const KEY = 'mums-secret-key-0123456789';
const START = new Date(2030, 5, 15, 12, 0, 0).getTime();
const sites = () =>
    filePolicyProvider(
        parseConfig(
            JSON.stringify({ services: { default: { keys: [{ label: 'Mum', key: KEY }] } } }),
            parseInterval,
            parseRange,
        ).sites,
    );

const captureLogs = async (action: () => unknown): Promise<string> => {
    const lines: string[] = [];
    const original = console.log;
    console.log = (line) => lines.push(String(line));
    try {
        await action();
    } finally {
        console.log = original;
    }
    return lines.join('\n');
};

const rig = async (t: TestContext, file: string, clock: { now: number }, logLevel = 'crit') => {
    const policy = sites();
    const traffic = new TrafficCounter({
        now: () => clock.now,
        upload: true,
        ...(policy.canonicalName ? { canonicalSite: policy.canonicalName } : {}),
    });
    const R = await startApp(t, { logLevel, policy, now: () => clock.now, traffic, stateFile: file });
    return { R, traffic };
};

const datagram = (fields: Record<string, unknown>) => `<190>Jun 15 12:00:00 nginx: ${JSON.stringify(fields)}`;

test('a message may say at most 2^40 bytes either way; a bigger one is ignored', () => {
    const message = (bytes: number, up: number) => JSON.stringify({ site: 'a', ip: IPV4_ONE, bytes, up });
    assert.deepEqual(parseTrafficMessage(message(MAX_MESSAGE_BYTES, MAX_MESSAGE_BYTES), true), {
        site: 'a',
        ip: IPV4_ONE,
        bytes: MAX_MESSAGE_BYTES,
        up: MAX_MESSAGE_BYTES,
    });
    assert.equal(parseTrafficMessage(message(MAX_MESSAGE_BYTES + 1, 0), true), null);
    assert.equal(parseTrafficMessage(message(0, MAX_MESSAGE_BYTES + 1), true), null);
    assert.equal(parseTrafficMessage(message(Number.MAX_SAFE_INTEGER, 0)), null);
    const counter = new TrafficCounter({ now: () => START, upload: true });
    assert.equal(
        counter.ingest(datagram({ site: 'a', ip: IPV4_ONE, bytes: 2 ** 53 - 1 }), '127.0.0.1', null),
        'unparsable',
    );
});

test('totals in memory stop at MAX_TOTAL instead of growing past what a number holds exactly', () => {
    const counter = new TrafficCounter({ now: () => START, upload: true });
    for (let i = 0; i < 3; i++) counter.record({ site: 'a', ip: IPV4_ONE, bytes: MAX_TOTAL, up: MAX_TOTAL });
    assert.equal(counter.unattributedOf('a')?.bytes, MAX_TOTAL);
    assert.equal(counter.unattributedOf('a')?.up, MAX_TOTAL);
    const history = new History(() => START, { upload: true });
    for (let i = 0; i < 3; i++) history.add('a', 'Mum', 1, MAX_TOTAL, MAX_TOTAL);
    const series = history.site('a');
    assert.ok(series);
    assert.equal(series.totalBytes, MAX_TOTAL);
    assert.equal(series.totalUp, MAX_TOTAL);
    assert.ok(series.bytes.every((value) => value <= MAX_TOTAL));
});

test('huge counts over several flushes and addresses: the database caps its sums and loads again', async (t) => {
    const file = path.join(tempDir(t), 'state.db');
    const clock = { now: START };
    const first = await rig(t, file, clock);
    await visit(first.R, '/verify', IPV4_ONE, `/?${KEY}`).expect(200);
    // the most each message may carry, from the visitor and from many others,
    // written by one flush after another into the same rows
    for (let flush = 0; flush < 3; flush++) {
        for (const ip of [IPV4_ONE, '8.8.8.8', '8.8.4.4', '9.9.9.9']) {
            first.traffic.record({ site: 'default', ip, bytes: MAX_TOTAL, up: MAX_TOTAL });
        }
        first.R.app.persistence.flush();
    }
    for (const table of ['traffic_5min', 'traffic_hour', 'traffic_day']) {
        const [largest] = queryDatabase(file, `SELECT MAX(bytes_down) AS down, MAX(bytes_up) AS up FROM ${table}`);
        assert.ok(largest);
        assert.equal(largest['down'], MAX_TOTAL, table);
        assert.equal(largest['up'], MAX_TOTAL, table);
    }

    // the restart reads it all back, with every sum at the cap
    const second = await rig(t, file, clock);
    const keys = await second.R.admin.get('/admin/keys').set('authorization', ADMIN_AUTH).expect(200);
    assert.match(keys.text, /9\.0 PB/);
});

test('a database already holding counts too large for a number loads: they are capped, with a warning', async (t) => {
    const file = path.join(tempDir(t), 'state.db');
    const clock = { now: START };
    const first = await rig(t, file, clock);
    await visit(first.R, '/verify', IPV4_ONE, `/?${KEY}`).expect(200);
    first.traffic.record({ site: 'default', ip: IPV4_ONE, bytes: 1000, up: 10 });
    first.R.app.persistence.flush();
    first.R.app.persistence.stop();

    // what an earlier version, which added up anything it was sent, could have written
    const db = new DatabaseSync(file);
    const huge = 2n ** 62n;
    for (const table of ['traffic_5min', 'traffic_hour', 'traffic_day']) {
        db.prepare(`UPDATE ${table} SET bytes_down = ?, bytes_up = ?`).run(huge, huge);
        db.prepare(
            `INSERT INTO ${table} (bucket, site, key_label, ip, requests, bytes_down, bytes_up) VALUES (?, 'default', '', '', ?, ?, ?)`,
        ).run(START - 60_000, huge, huge, huge);
    }
    db.prepare('UPDATE whitelist_entries SET bytes_down = ?, bytes_up = ?, requests = ?').run(huge, huge, huge);
    db.close();

    let second: Awaited<ReturnType<typeof rig>> | undefined;
    const logs = await captureLogs(async () => {
        second = await rig(t, file, clock, 'warn');
    });
    assert.ok(second, 'the app did not start');
    assert.match(logs, /"level":"warn".*Found 7 traffic rows .* too large to be real.*capped at 9007199254740991/);
    for (const table of ['traffic_5min', 'traffic_hour', 'traffic_day', 'whitelist_entries']) {
        const [largest] = queryDatabase(file, `SELECT MAX(bytes_down) AS down, MAX(bytes_up) AS up FROM ${table}`);
        assert.ok(largest);
        assert.equal(largest['down'], MAX_TOTAL, table);
        assert.equal(largest['up'], MAX_TOTAL, table);
    }
    // the visitor is still let in, and the pages draw
    await visit(second.R, '/verify', IPV4_ONE, '/').expect(200);
    await second.R.admin.get('/admin/').set('authorization', ADMIN_AUTH).expect(200);
    await second.R.admin.get('/admin/status').set('authorization', ADMIN_AUTH).expect(200);
    second.R.app.persistence.stop();

    // and the next start has nothing left to cap
    const again = await captureLogs(async () => {
        await rig(t, file, clock, 'warn');
    });
    assert.doesNotMatch(again, /too large to be real/);
});

test('any other number too large to read is a damaged row, not a failed start', async (t) => {
    const file = path.join(tempDir(t), 'state.db');
    const clock = { now: START };
    const first = await rig(t, file, clock);
    await visit(first.R, '/verify', IPV4_ONE, `/?${KEY}`).expect(200);
    first.R.app.persistence.flush();
    first.R.app.persistence.stop();

    // a second entry, a copy of the first but for a time no number can hold
    const db = new DatabaseSync(file);
    db.prepare(
        `INSERT INTO whitelist_entries (site, ip, created_at, last_seen_at, key_hash, country)
         SELECT site, '8.8.8.8', ?, last_seen_at, key_hash, country FROM whitelist_entries WHERE ip = ?`,
    ).run(2n ** 60n, IPV4_ONE);
    db.prepare(
        "INSERT INTO activity (at, kind, severity, ip, count) VALUES (?, 'admin_login_failed', 'warning', '8.8.4.4', 1)",
    ).run(2n ** 60n);
    db.close();

    let second: Awaited<ReturnType<typeof rig>> | undefined;
    const logs = await captureLogs(async () => {
        second = await rig(t, file, clock, 'warn');
    });
    assert.ok(second, 'the app did not start');
    assert.match(logs, /Ignored damaged rows in .*entries: 1, events: 1/);
    await visit(second.R, '/verify', IPV4_ONE, '/').expect(200);
    await visit(second.R, '/verify', '8.8.8.8', '/').expect(403);
});
