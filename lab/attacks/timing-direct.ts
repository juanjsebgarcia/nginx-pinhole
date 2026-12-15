// Do the answers' times give a secret away? Straight to Nginx Pinhole, from a
// foothold on the backend network (the timer of lab/faults/timing.yaml), with
// no proxy adding its own noise: the best seat an attacker could have.
//
// For each secret a visitor or an admin presents, thousands of wrong guesses
// of the same length are timed, one at a time and shuffled together: guesses
// wrong from the first character, guesses right for the first half, and
// guesses right but for the last character. If a comparison stopped at the
// first wrong character, the last kind would take measurably longer, and a
// secret could be found a character at a time. lib/timing.ts says what "told
// apart" means. The secrets:
//
//   - a link key (file mode), at every service of the lab, and the right key
//     while it is in use elsewhere (refused by key isolation, so the answer is
//     a 403 either way)
//   - an invite token: unknown, a pending one's but for the last character, a
//     revoked one's; and pending invites opened and released (a few)
//   - a link key in header mode, against a second Nginx Pinhole that takes its
//     policy from headers (only the timer can reach it), at many service names
//   - the admin password, from the timer's own addresses on the backend network
//
// Nginx Pinhole's limits on guessing would answer most of these guesses
// without looking at them, so the measurement keeps under every one of them:
// each address is a /48 of its own with at most 9 wrong guesses, and the
// guesses go in rounds of at most 99 a service (99 admin passwords), with a
// restart of the Nginx Pinhole being measured before each round
// (lib/timing.ts). Every sample is then found in the log: a step fails unless
// each one was answered by the comparison it times, never by a lockout. No
// `failures` alert is set off, and the lab's own addresses are never used. At
// the end the services are kicked, the invites made here are revoked, and the
// timer and the header-mode Nginx Pinhole are removed.
//
// Opt-in (about ten minutes): `npm run lab:attack timing`.
import { createInvite, forgetLiveInvites, kickAll, revokeInvite } from '../lib/admin.ts';
import { expect, scenario } from '../lib/scenario.ts';
import { ADMIN_PASSWORD, KINDS, PROXIES, keyOf, serviceOf } from '../lib/stack.ts';
import {
    ADMIN_BUDGET,
    ADMIN_POOL,
    HEADER_PINHOLE,
    HEADER_SECRET,
    PINHOLE,
    SAMPLES,
    SERVICE_BUDGET,
    XFF_HOLDER,
    compare,
    describe,
    expectTaken,
    inviteClasses,
    judge,
    keep,
    keyClasses,
    measure,
    once,
    onlyStatus,
    redeemClasses,
    removeTiming,
    startTiming,
    type Plan,
    type Site,
} from '../lib/timing.ts';

// the service whose key is held while the right key is tried from elsewhere: plain nginx's media service
const SERVICE = serviceOf('nginx');
// every service of the lab: more services, fewer rounds
const SERVICES = PROXIES.flatMap((proxy) => KINDS.map((kind) => ({ proxy, kind, name: serviceOf(proxy, kind) })));
const HELD_AT = SERVICES.findIndex(({ name }) => name === SERVICE);
const HEADER_KEY = 'lab-only-header-mode-key-not-a-secret';
// header mode takes any name after /verify?, each a service of its own
const HEADER_SITES = 20;
const PENDING_COUNT = 20;

const straight = (host: string): Pick<Plan, 'target' | 'carry' | 'source'> => ({
    target: { scheme: 'http', host, port: 3000 },
    carry: 'verify',
    source: 'xff',
});

// logs the holder in, so that the right key is then refused from anywhere else
const holdKey = async (host: string, site: Site, headers?: Record<string, string>): Promise<void> => {
    const statuses = await once(
        { ...straight(host), ...(headers === undefined ? {} : { headers }) },
        XFF_HOLDER,
        site,
        'held',
    );
    expect(
        Object.keys(statuses).length === 1 && statuses['200'] === 1,
        `the key holder was not let in: ${JSON.stringify(statuses)}`,
    );
};

export default scenario({
    id: 'timing-direct',
    title: 'timing: are keys, invite tokens and the admin password told apart by response time, straight to Nginx Pinhole',
    proxies: 'once',
    optIn: true,
    run: async (t) => {
        const made: string[] = [];
        await startTiming();
        try {
            for (const { name } of SERVICES) await kickAll(name);
            await forgetLiveInvites();

            await t.step(
                'a link key: a guess right but for the last character takes as long as a wrong one',
                async () => {
                    const sites: Site[] = SERVICES.map(({ proxy, kind, name }) => ({
                        site: name,
                        secrets: {
                            key: keyOf(proxy, 'Me', kind),
                            ...(name === SERVICE ? { held: keyOf('nginx', 'Spare') } : {}),
                        },
                    }));
                    const held = sites[HELD_AT];
                    if (held === undefined) throw new Error(`no service ${SERVICE}`);
                    const measured = await measure({
                        ...straight(PINHOLE),
                        perClass: SAMPLES,
                        sites,
                        classes: keyClasses([HELD_AT]),
                        budget: SERVICE_BUDGET,
                        pinhole: 'main',
                        afterRestart: () => holdKey(PINHOLE, held),
                    });
                    keep('direct-key', measured);
                    judge(
                        t.note,
                        measured,
                        'wrong from the first character',
                        {
                            'wrong from the first character': 403,
                            'right first half': 403,
                            'right but for the last character': 403,
                            'the right key': 403,
                        },
                        ['right first half', 'right but for the last character'],
                        SAMPLES,
                    );
                },
            );

            await t.step(
                'an invite token: one a character off a pending invite takes as long as an unknown one',
                async () => {
                    const sites: Site[] = [];
                    for (const { name } of SERVICES) {
                        const pending = await createInvite(name, 'Timing pending');
                        const revoked = await createInvite(name, 'Timing revoked');
                        made.push(pending.id, revoked.id);
                        await revokeInvite(revoked.id);
                        sites.push({ site: name, secrets: { pending: pending.token, revoked: revoked.token } });
                    }
                    const measured = await measure({
                        ...straight(PINHOLE),
                        perClass: SAMPLES,
                        sites,
                        classes: inviteClasses(),
                        budget: SERVICE_BUDGET,
                        pinhole: 'main',
                    });
                    keep('direct-invite', measured);
                    judge(
                        t.note,
                        measured,
                        'unknown token',
                        {
                            'unknown token': 403,
                            'pending token but for the last character': 403,
                            'revoked token': 403,
                        },
                        ['pending token but for the last character'],
                        SAMPLES,
                    );
                },
            );

            await t.step(
                'a pending invite is released (Release page 401, then redeemed) and an unknown token refused (403): timed for the record',
                async () => {
                    // one "site" for each invite, all the same service, so each is released once
                    const sites: Site[] = [];
                    for (let n = 0; n < PENDING_COUNT; n++) {
                        const invite = await createInvite(SERVICE, `Timing redeem ${n}`);
                        made.push(invite.id);
                        sites.push({ site: SERVICE, secrets: { pending: invite.token } });
                    }
                    const measured = await measure({
                        ...straight(PINHOLE),
                        perClass: PENDING_COUNT,
                        sites,
                        classes: redeemClasses(),
                        budget: Math.floor(SERVICE_BUDGET / PENDING_COUNT),
                        pinhole: 'main',
                    });
                    keep('direct-pending', measured);
                    const pending = measured.classes['pending token, Release pressed'];
                    t.note(`opening a pending link answered ${JSON.stringify(pending?.opened ?? {})}`);
                    expectTaken(measured, {
                        'pending token, Release pressed': PENDING_COUNT,
                        'unknown token': PENDING_COUNT,
                    });
                    expect(
                        JSON.stringify(pending?.opened) === JSON.stringify({ 401: PENDING_COUNT }),
                        'a pending link did not show the Release page (401)',
                    );
                    // straight, as the nginx snippet asks: the press is answered 401, and nginx then asks /release
                    expect(
                        onlyStatus(measured, 'pending token, Release pressed', 401),
                        'a pending invite was not redeemed',
                    );
                    expect(onlyStatus(measured, 'unknown token', 403), 'an unknown token was not refused');
                    t.note(describe(compare(measured, 'pending token, Release pressed', 'unknown token')));
                    t.note('the answers differ anyway (the invite is used, or 403), so the time tells nothing more');
                },
            );

            await t.step(
                'header mode: a key guess right but for the last character takes as long as a wrong one',
                async () => {
                    const headers = { [`x-nipw-${HEADER_SECRET}-key`]: HEADER_KEY };
                    const sites: Site[] = Array.from({ length: HEADER_SITES }, (_, n) => ({
                        site: `timing${n}`,
                        secrets: { key: HEADER_KEY, held: HEADER_KEY },
                    }));
                    const held = sites[0];
                    if (held === undefined) throw new Error('no header-mode site');
                    const measured = await measure({
                        ...straight(HEADER_PINHOLE),
                        headers,
                        perClass: SAMPLES,
                        sites,
                        classes: keyClasses([0]),
                        budget: SERVICE_BUDGET,
                        pinhole: 'headers',
                        // it keeps no state, so the holder logs in again after each restart
                        afterRestart: () => holdKey(HEADER_PINHOLE, held, headers),
                    });
                    keep('direct-header', measured);
                    judge(
                        t.note,
                        measured,
                        'wrong from the first character',
                        {
                            'wrong from the first character': 403,
                            'right first half': 403,
                            'right but for the last character': 403,
                            'the right key': 403,
                        },
                        ['right first half', 'right but for the last character'],
                        SAMPLES,
                    );
                },
            );

            await t.step(
                'the admin password: a guess right but for the last character takes as long as a wrong one',
                async () => {
                    const measured = await measure({
                        target: { scheme: 'http', host: PINHOLE, port: 3001 },
                        carry: 'admin',
                        source: 'bind',
                        addresses: ADMIN_POOL,
                        perClass: SAMPLES,
                        sites: [{ secrets: { key: ADMIN_PASSWORD } }],
                        classes: [
                            {
                                name: 'wrong from the first character',
                                from: 'key',
                                keep: 'none',
                                counts: true,
                                answeredBy: /^Failed admin login\.$/,
                            },
                            {
                                name: 'right but for the last character',
                                from: 'key',
                                keep: 'butLast',
                                counts: true,
                                answeredBy: /^Failed admin login\.$/,
                            },
                            // past the login, the probe's path is not a page
                            {
                                name: 'the right password',
                                from: 'key',
                                keep: 'whole',
                                counts: false,
                                answeredBy: /Route not found\./,
                            },
                        ],
                        budget: ADMIN_BUDGET,
                        pinhole: 'main',
                    });
                    keep('direct-admin', measured);
                    judge(
                        t.note,
                        measured,
                        'wrong from the first character',
                        {
                            'wrong from the first character': 401,
                            'right but for the last character': 401,
                            'the right password': 404,
                        },
                        ['right but for the last character'],
                        SAMPLES,
                    );
                },
            );
        } finally {
            for (const { name } of SERVICES) await kickAll(name);
            for (const id of made) await revokeInvite(id);
            await removeTiming();
        }
    },
});
