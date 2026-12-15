// Two fixes of the second security sweep seen from a foothold on the home
// server's own network, straight to Nginx Pinhole (runs once):
//
// - V5: every answer of /verify and /release says it must not be stored, so
//   a cache the proxy inherited (proxy_cache) cannot hand one visitor's 200
//   to the next.
// - A1: guessing the admin password is slowed for real. After ten wrong
//   passwords an address waits before its password is even looked at, the
//   right one included, so giving up on slow answers learns nothing; more
//   than two waiting at once from one address get 429; and the owner, at an
//   address that has given no wrong password, is answered at once meanwhile.
import { adminGet } from '../lib/admin.ts';
import { attachToBackend, detachFromBackend, startPinhole, stopPinhole } from '../lib/attack.ts';
import { visit } from '../lib/devices.ts';
import { expect, scenario } from '../lib/scenario.ts';
import { ADDRESS, ADMIN_PASSWORD, inContainer, keyOf, serviceOf } from '../lib/stack.ts';

const ATTACKER_BACKEND_IP = '172.30.39.197';

// Runs an async script in the attacker's container and returns what it prints as JSON.
const fromFoothold = async <T>(body: string): Promise<T> => {
    const done = await inContainer('attacker', ['node', '-e', `(async () => {${body}})()`]);
    if (done.code !== 0 || done.stdout.trim() === '') {
        throw new Error(`the script in the attacker failed: ${done.stderr || `exit code ${done.code}`}`);
    }
    return JSON.parse(done.stdout) as T;
};

interface Answer {
    status: number;
    cc: string | null;
}

interface Timed {
    status: number;
    ms: number;
}

export default scenario({
    id: 'sweep-direct',
    title: 'V5 Cache-Control on /verify and /release; A1 admin password guessing slowed',
    proxies: 'once',
    run: async (t) => {
        const service = serviceOf('npm', 'home');

        await t.step('the attacker joins the home network', async () => {
            await detachFromBackend('attacker').catch(() => undefined); // in case a previous run left it attached
            await attachToBackend('attacker', ATTACKER_BACKEND_IP);
        });

        await t.step('V5: /verify and /release answers carry Cache-Control: no-store', async () => {
            const open = await visit('phone', { proxy: 'npm', kind: 'home', path: `/?${keyOf('npm', 'Me', 'home')}` });
            expect(open.status === 200, `the phone could not open the pinhole: ${open.status}`);
            const seen = await fromFoothold<Record<string, Answer>>(`
const get = async (path, headers) => {
  const r = await fetch('http://${ADDRESS.pinhole}:3000' + path, { headers, redirect: 'manual' });
  await r.text();
  return { status: r.status, cc: r.headers.get('cache-control') };
};
console.log(JSON.stringify({
  admitted: await get('/verify?${service}', { 'X-Forwarded-For': '${ADDRESS.guest}', 'X-Original-URI': '/' }),
  stranger: await get('/verify?${service}', { 'X-Forwarded-For': '198.51.100.77', 'X-Original-URI': '/' }),
  release: await get('/release', { 'X-Forwarded-For': '198.51.100.77', 'X-Original-URI': '/' }),
}));`);
            for (const [what, answer] of Object.entries(seen)) {
                t.note(`${what}: ${answer.status}, Cache-Control: ${answer.cc ?? '(none)'}`);
                expect(
                    /\bno-store\b/.test(answer.cc ?? ''),
                    `${what} (${answer.status}) has no Cache-Control: no-store`,
                );
            }
            expect(seen['admitted']?.status === 200, `the admitted visitor got ${seen['admitted']?.status}`);
            expect(seen['stranger']?.status === 403, `the stranger got ${seen['stranger']?.status}`);
            await visit('phone', { proxy: 'npm', kind: 'home', path: '/?LOGOUT' });
        });

        await t.step(
            'A1: after ten wrong admin passwords every password waits first, and the owner does not',
            async () => {
                // a clean start: the counts are in memory, and a run within ten
                // minutes of the last would otherwise begin already delayed
                await stopPinhole();
                await startPinhole();
                const seen = await fromFoothold<{ first: Timed[]; eleventh: Timed; parallel: Timed[]; right: Timed }>(`
const auth = (p) => 'Basic ' + Buffer.from('admin:' + p).toString('base64');
const timed = async (p) => {
  const started = Date.now();
  const r = await fetch('http://${ADDRESS.pinhole}:3001/admin/', { headers: { authorization: auth(p) } });
  await r.text();
  return { status: r.status, ms: Date.now() - started };
};
const first = [];
for (let i = 0; i < 10; i++) first.push(await timed('a-wrong-admin-password-' + i));
const eleventh = await timed('a-wrong-admin-password-10');
const parallel = await Promise.all([1, 2, 3, 4].map((i) => timed('a-wrong-admin-password-p' + i)));
const right = await timed('${ADMIN_PASSWORD}');
console.log(JSON.stringify({ first, eleventh, parallel, right }));`);
                const slowest = Math.max(...seen.first.map(({ ms }) => ms));
                t.note(`first ten: ${seen.first.map(({ status }) => status).join(' ')}, slowest ${slowest} ms`);
                t.note(`eleventh: ${seen.eleventh.status} after ${seen.eleventh.ms} ms`);
                t.note(`four at once: ${seen.parallel.map(({ status, ms }) => `${status}/${ms} ms`).join(', ')}`);
                t.note(`the right password from the guesser: ${seen.right.status} after ${seen.right.ms} ms`);
                expect(
                    seen.first.every(({ status }) => status === 401),
                    'one of the first ten was not a 401',
                );
                expect(slowest < 1000, `the first ten were already delayed (${slowest} ms)`);
                expect(
                    seen.eleventh.status === 401 && seen.eleventh.ms >= 900,
                    'the eleventh was not delayed by a second',
                );
                const refused = seen.parallel.filter(({ status }) => status === 429);
                expect(
                    refused.length === 2,
                    `${refused.length} of four at once got 429, not the two beyond the two waiting`,
                );
                expect(
                    refused.every(({ ms }) => ms < 1000),
                    'a 429 was not answered at once',
                );
                expect(
                    seen.parallel.filter(({ status }) => status === 401).every(({ ms }) => ms >= 1900),
                    'a waiting password was checked before its delay',
                );
                // the right password waits as long as a wrong one would: nothing to learn from dropping slow answers
                expect(
                    seen.right.status === 200 && seen.right.ms >= 7500,
                    'the right password was not delayed like a wrong one',
                );

                const started = Date.now();
                const owner = await adminGet('/admin/');
                const ms = Date.now() - started;
                t.note(`the owner, from an address without failures: ${owner.status} after ${ms} ms`);
                expect(owner.status === 200 && ms < 1000, `the owner was slowed down: ${owner.status} after ${ms} ms`);
            },
        );

        await t.step('the attacker leaves the home network again', async () => {
            await detachFromBackend('attacker').catch(() => undefined);
        });
    },
});
