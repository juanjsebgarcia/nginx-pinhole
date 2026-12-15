import { test } from 'node:test';
import assert from 'node:assert/strict';
import { startApp, send, closeServer, portOf, LEGACY_HEADERS } from './helpers.ts';
import { createApp } from '../lib/app.ts';

test('explicit approve gets 200', async (t) => {
    const R = await startApp(t);
    await R.get('/approve').expect(200, 'APPROVED');
});

test('explicit reject gets 403', async (t) => {
    const R = await startApp(t);
    await R.get('/reject').expect(403, 'REJECTED');
});

test('root path gets 404', async (t) => {
    const R = await startApp(t);
    await R.get('/').expect(404, 'NOT FOUND');
});

test('random path gets 404', async (t) => {
    const R = await startApp(t);
    await R.get('/' + (Math.random() + 1).toString(36).substring(7)).expect(404, 'NOT FOUND');
});

test('every answer of /verify and /release says it must not be cached', async (t) => {
    const R = await startApp(t);
    const verify = (uri: string, ip = '1.2.3.4') =>
        R.get('/verify').set('x-nipw-key', 'GoodKey1').set('x-original-uri', uri).set('x-forwarded-for', ip);
    const answers = [
        await verify('/?GoodKey1').expect(200),
        await verify('/page').expect(200),
        await verify('/page', '5.6.7.8').expect(403),
        await R.get('/verify').expect(403),
        await R.get('/release').expect(403),
        await R.post('/verify').expect(405),
        await send({ port: R.port, path: '//', timeout: 2000 }),
    ];
    for (const answer of answers) assert.equal(answer.headers['cache-control'], 'no-store, private', answer.text);
});

test('POST method gets 405', async (t) => {
    const R = await startApp(t);
    await R.post('/').expect(405, 'METHOD NOT ALLOWED');
});

test('unparsable request gets 400 instead of hanging', async (t) => {
    const server = createApp('crit', LEGACY_HEADERS).server;
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    t.after(() => closeServer(server));
    const res = await send({ port: portOf(server), path: '//', timeout: 2000 });
    assert.equal(res.status, 400, `expected 400, got ${res.status}`);
});
