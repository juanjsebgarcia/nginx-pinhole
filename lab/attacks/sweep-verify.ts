// What counts as a login attempt, and who may log a household out
// (docs/how-it-works.md, "What counts as a wrong key"), through each proxy:
//
// - V1: an app's own queries (`?SortBy=Name`, `/Items?SortBy=Name&Limit=50`)
//   are not wrong keys. A household whose access has timed out sends plenty of
//   them; counting them locked the household out of logging in again.
// - V3: a TOTP code given without a key (`?:123456`) is an attempt and is
//   counted, so it cannot be used to hold a service's back-off without ever
//   being locked out.
// - V2: `?LOGOUT` is honoured only when the visitor opens it from the
//   service's own site or directly. A page elsewhere (an <img> tag, a link)
//   cannot log the household out.
//
// The `home` services are used: their one key may be used from many networks
// at once, so these steps do not disturb the key isolation of the media ones.
import { admittedOn } from '../lib/admin.ts';
import { NAVIGATION_HEADERS, leaked, reachedService, visit } from '../lib/devices.ts';
import { expect, scenario } from '../lib/scenario.ts';
import { ADDRESS, keyOf, serviceOf, spareAddress } from '../lib/stack.ts';

// more than the ten wrong guesses that lock an address out
const MANY = 12;

export default scenario({
    id: 'sweep-verify',
    title: 'V1/V2/V3: app queries never lock out, a code alone is counted, cross-site ?LOGOUT is ignored',
    run: async (t) => {
        const { proxy } = t;
        const kind = 'home';
        const service = serviceOf(proxy, kind);
        const key = keyOf(proxy, 'Me', kind);

        await t.step('V1: an app’s own queries, many more than ten, never lock the address out', async () => {
            const from = spareAddress();
            const queries = ['/?SortBy=Name', '/Items?SortBy=Name&Limit=50', '/?x'];
            // as a TV app sends them (no Fetch Metadata) and as a page's script does
            const kinds: Record<string, string>[] = [{}, { 'Sec-Fetch-Mode': 'cors', 'Sec-Fetch-Dest': 'empty' }];
            let sent = 0;
            for (let i = 0; i < MANY; i++) {
                for (const headers of kinds) {
                    const path = queries[i % queries.length] ?? '/';
                    const seen = await visit('attacker', { proxy, kind, from, path, headers });
                    expect(seen.status === 403 && !leaked(seen), `${path} answered ${seen.status}`);
                    sent++;
                }
            }
            t.note(`${sent} app queries from ${from}, all 403`);
            const login = await visit('attacker', { proxy, kind, from, path: `/?${key}` });
            expect(
                login.status === 200 && reachedService(login),
                `the right key after ${sent} app queries got ${login.status}: the address was locked out`,
            );
            expect((await admittedOn(service)).includes(from), `${from} is not listed as admitted`);
            await visit('attacker', { proxy, kind, from, path: '/?LOGOUT' });
            expect(!(await admittedOn(service)).includes(from), `${from} is still admitted after ?LOGOUT`);
        });

        await t.step('V3: a TOTP code without a key (?:123456) is counted as a wrong guess', async () => {
            const from = spareAddress();
            for (let i = 0; i < 10; i++) {
                const seen = await visit('attacker', { proxy, kind, from, path: '/?:123456' });
                expect(seen.status === 403 && !leaked(seen), `?:123456 answered ${seen.status}`);
            }
            const login = await visit('attacker', { proxy, kind, from, path: `/?${key}` });
            t.note(`the right key after ten codes alone: ${login.status}`);
            expect(
                login.status === 403 && !leaked(login),
                `the right key after ten codes alone got ${login.status}: the codes were not counted`,
            );
            expect(!(await admittedOn(service)).includes(from), `${from} was admitted while locked out`);
        });

        await t.step('V2: a ?LOGOUT from another site, as an image or a link, leaves the household in', async () => {
            const open = await visit('phone', { proxy, kind, path: `/?${key}` });
            expect(open.status === 200, `the phone could not open the pinhole: ${open.status}`);
            const crossSite: [string, Record<string, string>][] = [
                [
                    'an <img> on another site',
                    { 'Sec-Fetch-Site': 'cross-site', 'Sec-Fetch-Mode': 'no-cors', 'Sec-Fetch-Dest': 'image' },
                ],
                ['a link followed from another site', { ...NAVIGATION_HEADERS, 'Sec-Fetch-Site': 'cross-site' }],
                [
                    'a fetch() from the service’s own page',
                    { 'Sec-Fetch-Site': 'same-origin', 'Sec-Fetch-Mode': 'cors', 'Sec-Fetch-Dest': 'empty' },
                ],
            ];
            for (const [what, headers] of crossSite) {
                const seen = await visit('phone', { proxy, kind, path: '/?LOGOUT', headers });
                t.note(`${what}: ${seen.status}`);
                expect((await admittedOn(service)).includes(ADDRESS.guest), `${what} logged the household out`);
                const tv = await visit('tv', { proxy, kind });
                expect(reachedService(tv), `after ${what} the TV got ${tv.status}`);
            }
        });

        await t.step('V2: a ?LOGOUT opened on the service’s own site still logs out', async () => {
            const bye = await visit('phone', {
                proxy,
                kind,
                path: '/?LOGOUT',
                headers: { ...NAVIGATION_HEADERS, 'Sec-Fetch-Site': 'same-origin' },
            });
            expect(bye.status === 403, `?LOGOUT answered ${bye.status}`);
            expect(!(await admittedOn(service)).includes(ADDRESS.guest), 'the guest network is still admitted');
            const tv = await visit('tv', { proxy, kind });
            expect(tv.status === 403 && !leaked(tv), `after the logout the TV got ${tv.status}`);
        });
    },
});
