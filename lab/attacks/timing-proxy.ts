// The same question as timing-direct, asked as a stranger on the internet
// would: link keys and invite tokens presented in the address of a visit,
// through each proxy, over TLS, from the timer of lab/faults/timing.yaml on
// the internet network. The proxy's own work is added to every answer; what
// matters is whether a guess right but for the last character still stands out
// from one wrong from the first. The admin password is not behind a proxy and
// header mode is a proxy configuration of its own, so both are timed straight
// only (timing-direct).
//
// A stranger is one visitor per IPv6 /48 here: the timer connects from
// addresses of its own 2001:db8:8000::/33, each in a /48 of its own with at
// most 9 wrong guesses, and the guesses go to the proxy's four services in
// rounds of at most 99 a service, with Nginx Pinhole restarted before each
// round (lib/timing.ts), so no lockout or back-off answers them and no
// `failures` alert is set off. Every sample is then found in Nginx Pinhole's
// log: a step fails unless each one was answered by the comparison it times.
// The proxy is given a route back to the timer for the length of the scenario,
// in its own `-routes` container. At the end the services are kicked, the
// invites made here are revoked, the route is taken away and the timer is
// removed.
//
// Opt-in (a few minutes for each proxy): `npm run lab:attack timing`, and
// `--proxy=nginx` for one proxy.
import { createInvite, forgetLiveInvites, kickAll, revokeInvite } from '../lib/admin.ts';
import { expect, scenario } from '../lib/scenario.ts';
import { KINDS, PROXY_ADDRESS, hostOf, keyOf, serviceOf } from '../lib/stack.ts';
import {
    BIND_HOLDER,
    SAMPLES,
    SERVICE_BUDGET,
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
    routeProxyToTimer,
    startTiming,
    unrouteProxy,
    type Plan,
    type Site,
} from '../lib/timing.ts';

const PENDING_COUNT = 20;

export default scenario({
    id: 'timing-proxy',
    title: 'timing: are link keys and invite tokens told apart by response time, through the proxy',
    optIn: true,
    run: async (t) => {
        const { proxy } = t;
        // the proxy's four services (media, home, short, geo): more services, fewer rounds
        const services = KINDS.map((kind) => ({ kind, name: serviceOf(proxy, kind), host: hostOf(proxy, kind) }));
        // the right key is tried at the media service, where it is held
        const mediaAt = services.findIndex(({ kind }) => kind === 'media');
        const media = services[mediaAt];
        if (media === undefined) throw new Error('no media service');
        const visit: Pick<Plan, 'target' | 'carry' | 'source'> = {
            target: { scheme: 'https', host: PROXY_ADDRESS[proxy].internet6, port: 443 },
            carry: 'visit',
            source: 'bind',
        };
        const made: string[] = [];
        await startTiming();
        await routeProxyToTimer(proxy);
        try {
            for (const { name } of services) await kickAll(name);
            await forgetLiveInvites();

            await t.step(
                'a link key: a guess right but for the last character takes as long as a wrong one',
                async () => {
                    const sites: Site[] = services.map(({ kind, host }) => ({
                        host,
                        secrets: {
                            key: keyOf(proxy, 'Me', kind),
                            ...(kind === 'media' ? { held: keyOf(proxy, 'Spare') } : {}),
                        },
                    }));
                    const held = sites[mediaAt];
                    if (held === undefined) throw new Error('no media site');
                    const measured = await measure({
                        ...visit,
                        perClass: SAMPLES,
                        sites,
                        classes: keyClasses([mediaAt]),
                        budget: SERVICE_BUDGET,
                        pinhole: 'main',
                        // the holder's access is kept across the restart; logging in again just confirms it
                        afterRestart: async () => {
                            const statuses = await once(visit, BIND_HOLDER, held, 'held');
                            expect(
                                Object.keys(statuses).length === 1 && statuses['200'] === 1,
                                `the key holder was not let in: ${JSON.stringify(statuses)}`,
                            );
                        },
                    });
                    keep(`${proxy}-key`, measured);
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
                    for (const { name, host } of services) {
                        const pending = await createInvite(name, 'Timing pending');
                        const revoked = await createInvite(name, 'Timing revoked');
                        made.push(pending.id, revoked.id);
                        await revokeInvite(revoked.id);
                        sites.push({ host, secrets: { pending: pending.token, revoked: revoked.token } });
                    }
                    const measured = await measure({
                        ...visit,
                        perClass: SAMPLES,
                        sites,
                        classes: inviteClasses(),
                        budget: SERVICE_BUDGET,
                        pinhole: 'main',
                    });
                    keep(`${proxy}-invite`, measured);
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
                'a pending invite is released (Release page 401, Release pressed 303) and an unknown token refused (403): timed for the record',
                async () => {
                    // one "site" for each invite, all the media service, so each is released once
                    const sites: Site[] = [];
                    for (let n = 0; n < PENDING_COUNT; n++) {
                        const invite = await createInvite(media.name, `Timing redeem ${n}`);
                        made.push(invite.id);
                        sites.push({ host: media.host, secrets: { pending: invite.token } });
                    }
                    const measured = await measure({
                        ...visit,
                        perClass: PENDING_COUNT,
                        sites,
                        classes: redeemClasses(),
                        budget: Math.floor(SERVICE_BUDGET / PENDING_COUNT),
                        pinhole: 'main',
                    });
                    keep(`${proxy}-pending`, measured);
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
                    expect(
                        onlyStatus(measured, 'pending token, Release pressed', 303),
                        `pressing Release did not lead on to the service (303): ${JSON.stringify(pending?.statuses ?? {})}`,
                    );
                    expect(onlyStatus(measured, 'unknown token', 403), 'an unknown token was not refused');
                    t.note(describe(compare(measured, 'pending token, Release pressed', 'unknown token')));
                    t.note('the answers differ anyway (the invite is used, or 403), so the time tells nothing more');
                },
            );
        } finally {
            for (const { name } of services) await kickAll(name);
            for (const id of made) await revokeInvite(id);
            await unrouteProxy(proxy);
            await removeTiming();
        }
    },
});
