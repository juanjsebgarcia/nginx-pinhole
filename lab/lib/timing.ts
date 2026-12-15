// What the timing scenarios share: the `timer` container and the header-mode
// Nginx Pinhole that lab/faults/timing.yaml adds, the fresh addresses each run
// takes, the rounds a measurement is made in, the check that every sample was
// answered by the comparison it is meant to time, and the statistics that say
// whether two classes of guess are told apart by how long the answer takes.
//
// The test is a Mann-Whitney U on the two sets of times (no assumption about
// their shape, which for response times is long-tailed), with Cliff's delta
// as the size of the difference: the chance that a time of one class is
// larger than a time of the other, less the reverse. Two classes are told
// apart when the difference is significant (p < 0.001), however small: an
// attacker who can repeat a guess can average away noise, so a consistent
// shift of a few microseconds is enough in principle. With 2000 samples a
// class, a shift of about a tenth of the spread of the times is detected.
// About one run in a hundred fails by chance across all the steps, so a
// failure is run again before it is believed: a real leak comes back.
//
// Nginx Pinhole's limits on guessing (lib/guesses.ts, lib/alerts.ts,
// middleware/admin_auth.ts) answer most wrong guesses without looking at them
// once they are reached, and that answer is the same 403 (or 401): a run that
// ran into them would time the lockout, not the comparison, and pass. Within
// 10 minutes they let through, at most:
//
//   - 9 wrong guesses from an address, counted by its IPv6 /64, and 29 from a
//     /56 and 59 from a /48: each address here is in a /48 of its own
//   - 99 on a service, from all addresses together: a measurement is spread
//     over several services, and made in rounds of at most 99 wrong guesses a
//     service, with the Nginx Pinhole being measured restarted cleanly before
//     each round, as its counts are kept in memory only (by design: a restart
//     forgets them). Header mode takes any service name, so it is given many.
//   - 99 wrong admin passwords from all addresses together: the same, in
//     rounds of 99
//
// (The per-key back-off applies to services with TOTP, which none here has;
// the 20 000-address table is never near full with a restart every round.)
// And every sample is then looked up in Nginx Pinhole's log, by the number
// its path carries: a step fails, rather than passes, when any sample was
// answered by a lockout or anything but the comparison it is meant to time.
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pinholeAnswers } from './attack.ts';
import {
    COMPOSE_ARGS,
    LAB_DIR,
    PROJECT,
    STATE_DIR,
    docker,
    ensureDocker,
    run,
    waitFor,
    type Executed,
} from './stack.ts';

const OVERLAY = ['-f', path.join(LAB_DIR, 'faults', 'timing.yaml')];
const TIMER = `${PROJECT}-timer-1`;
const MAIN_PINHOLE = `${PROJECT}-nginx-pinhole-1`;
const HEADERS_PINHOLE = `${PROJECT}-pinhole-headers-1`;
const SERVICES = ['timer', 'timer-routes', 'pinhole-headers'];

export const HEADER_PINHOLE = '172.30.39.71';
export const HEADER_SECRET = 'labonlyheadersecret';
export const PINHOLE = '172.30.39.20';
const TIMER_INTERNET6 = '2001:db8:113::70';
// The timer's addresses are 2001:db8:<block>::1, one /48 each: blocks
// 0x8000-0xffff (2001:db8:8000::/33, a local route in the timer) for visits
// through a proxy, and 0x4000-0x7fff for the addresses named in
// X-Forwarded-For straight to Nginx Pinhole (never connected from). The first
// block of each is the key holder's, never handed out.
const V6BASE = '2001:db8';
const BIND_RANGE = { first: 0x8000, end: 0x10000, route: '2001:db8:8000::/33' };
const XFF_RANGE = { first: 0x4000, end: 0x8000 };
export const BIND_HOLDER = '2001:db8:8000::1';
export const XFF_HOLDER = '2001:db8:4000::1';
// the timer's own addresses on the backend network, for the admin port
export const ADMIN_POOL = Array.from({ length: 170 }, (_, n) => `172.30.39.${80 + n}`);

// The limits a round keeps under (see the top of this file).
export const SERVICE_BUDGET = 99;
export const ADMIN_BUDGET = 99;
const PER_ADDRESS = 9;

// ---- how many samples ----

const setting = (name: string, fallback: number, max: number): number => {
    const value = Number(process.env[name] ?? fallback);
    return Number.isFinite(value) && value >= 1 ? Math.min(Math.floor(value), max) : fallback;
};
// samples per class of guess, straight and through a proxy
export const SAMPLES = setting('LAB_TIMING_SAMPLES', 2000, 5000);
// the least time between two requests: about 140 a second, inside the lab's cap of 200
export const GAP_MS = 7;
// requests that present nothing at the start of each round, after the restart
const WARMUPS = 60;

// ---- the overlay ----

const composeTiming = (...args: string[]): Promise<Executed> => run('docker', [...COMPOSE_ARGS, ...OVERLAY, ...args]);

const headerPinholeAnswers = async (): Promise<boolean> =>
    (await docker('exec', TIMER, 'wget', '-qO-', `http://${HEADER_PINHOLE}:3000/healthz`)).stdout.trim() === 'OK';

export const startTiming = async (): Promise<void> => {
    await ensureDocker();
    const done = await composeTiming('up', '-d', '--no-deps', ...SERVICES);
    if (done.code !== 0) throw new Error(`starting the timer failed:\n${done.stderr}`);
    const ready = await waitFor(async () => {
        const routes = await docker('exec', `${PROJECT}-timer-routes-1`, 'test', '-e', '/tmp/ready');
        return routes.code === 0 && (await headerPinholeAnswers());
    }, 30);
    if (!ready) throw new Error('the timer or the header-mode Nginx Pinhole did not come up');
};

export const removeTiming = async (): Promise<void> => {
    await composeTiming('rm', '-sf', ...SERVICES);
};

// The proxy's way back to the timer's addresses, added in its own -routes
// container (which shares the proxy's network namespace) and taken away afterwards.
export const routeProxyToTimer = async (proxy: string): Promise<void> => {
    const done = await docker(
        'exec',
        `${PROJECT}-${proxy}-routes-1`,
        'ip',
        '-6',
        'route',
        'replace',
        BIND_RANGE.route,
        'via',
        TIMER_INTERNET6,
    );
    if (done.code !== 0) throw new Error(`routing ${proxy} to the timer failed: ${done.stderr}`);
};
export const unrouteProxy = async (proxy: string): Promise<void> => {
    await docker('exec', `${PROJECT}-${proxy}-routes-1`, 'ip', '-6', 'route', 'del', BIND_RANGE.route);
};

// ---- restarting the Nginx Pinhole being measured ----

export type PinholeKind = 'main' | 'headers';

// A clean restart (SIGTERM, as `docker restart` sends): the state database is
// saved and read back, and the in-memory counts of wrong guesses start again.
export const restart = async (which: PinholeKind): Promise<void> => {
    const name = which === 'main' ? MAIN_PINHOLE : HEADERS_PINHOLE;
    const done = await docker('restart', '--time', '10', name);
    if (done.code !== 0) throw new Error(`restarting ${name} failed: ${done.stderr}`);
    const ready = await waitFor(which === 'main' ? pinholeAnswers : headerPinholeAnswers, 30, 200);
    if (!ready) throw new Error(`${name} did not come back after a restart`);
};

// ---- fresh addresses ----

// The next `count` /48s of the timer's straight or bound range, never handed
// out twice in a row of runs (the place is kept in lab/.state).
const takeBlocks = (which: 'bind' | 'xff', count: number): number => {
    const range = which === 'bind' ? BIND_RANGE : XFF_RANGE;
    const file = path.join(STATE_DIR, `timing-next-${which}48`);
    // with no record (a fresh lab:up), start somewhere at random
    let next = range.first + 1 + Math.floor(Math.random() * 0x2000);
    try {
        next = Number(fs.readFileSync(file, 'utf8')) || next;
    } catch {
        // first use
    }
    if (next <= range.first || next + count >= range.end) next = range.first + 1;
    fs.mkdirSync(STATE_DIR, { recursive: true });
    fs.writeFileSync(file, String(next + count));
    return next;
};

// ---- the plan of a measurement ----

// A service Nginx Pinhole knows, and the secrets of it a guess can be made from.
export interface Site {
    // the name asked about on /verify (straight to Nginx Pinhole)
    site?: string;
    // the host name of a visit through a proxy
    host?: string;
    secrets: Record<string, string>;
}

export interface ClassSpec {
    name: string;
    // which of the site's secrets the guess is made from, and how much of it
    // is kept (see lab/containers/timer.ts)
    from: string;
    keep: 'none' | 'half' | 'butLast' | 'whole';
    // whether a guess of this class counts towards the lockout (a wrong one does)
    counts: boolean;
    // the sites a guess of this class may go to (all of them when absent)
    sites?: number[];
    // an invite link opened, then Release pressed; the press is timed
    release?: boolean;
    // the log line of the comparison this class is meant to time; for the
    // admin password's wrong guesses, which are logged without the path, the
    // lines are counted by the timer's addresses instead
    answeredBy: RegExp;
}

export interface Plan {
    target: { scheme: 'http' | 'https'; host: string; port: number };
    carry: 'verify' | 'visit' | 'admin';
    headers?: Record<string, string>;
    source: 'xff' | 'bind';
    // the admin port's pool (when absent, fresh /48s)
    addresses?: string[];
    perClass: number;
    sites: Site[];
    classes: ClassSpec[];
    // how many wrong guesses one site may take in a round: SERVICE_BUDGET,
    // or ADMIN_BUDGET for the admin port (one "site")
    budget: number;
    // the Nginx Pinhole restarted before each round, whose log is read
    pinhole: PinholeKind;
    // what must be done again after each restart (a key holder logged in)
    afterRestart?: () => Promise<void>;
}

// How the samples of a class were answered, by Nginx Pinhole's log.
export interface Answered {
    // by the comparison the class is meant to time
    comparison: number;
    // by a lockout or a back-off, without looking at the guess
    lockout: number;
    // by something else
    other: number;
    // no log line for it
    unseen: number;
    // one of the other answers, for the report
    example?: string;
}

export interface Timed {
    us: number[];
    statuses: Record<string, number>;
    ids: number[];
    // what opening the link answered, before Release was pressed
    opened: Record<string, number>;
    answered: Answered;
}

export interface Measured {
    classes: Record<string, Timed>;
    rounds: number;
    addresses: number;
    requests: number;
    fresh: number;
    ms: number;
    // the warm-up requests' statuses, all rounds together
    warm: Record<string, number>;
}

interface RoundResult {
    classes: Record<string, Omit<Timed, 'answered'>>;
    warm: Record<string, number>;
    addresses: number;
    requests: number;
    fresh: number;
    ms: number;
    nextId: number;
}

// Runs one round in the timer, as lab/containers/timer.ts takes it.
const runRound = async (round: Record<string, unknown>): Promise<RoundResult> => {
    await ensureDocker();
    const done = await docker('exec', TIMER, 'node', '/lab/timer.ts', JSON.stringify({ ...round, gapMs: GAP_MS }));
    let parsed: RoundResult | { error: string };
    try {
        parsed = JSON.parse(done.stdout) as RoundResult | { error: string };
    } catch {
        throw new Error(`the timer failed: ${done.stderr || done.stdout}`);
    }
    if ('error' in parsed) throw new Error(`the timer failed: ${parsed.error}`);
    return parsed;
};

// the class as the timer takes it: the log line it is checked against stays here
const forTimer = ({ name, from, keep, counts, sites, release }: ClassSpec): Omit<ClassSpec, 'answeredBy'> => ({
    name,
    from,
    keep,
    counts,
    ...(sites === undefined ? {} : { sites }),
    ...(release === undefined ? {} : { release }),
});

// One request with the whole secret, not timed and not checked against the
// log: a key holder logging in. Returns the statuses it got.
export const once = async (
    plan: Pick<Plan, 'target' | 'carry' | 'headers' | 'source'>,
    address: string,
    site: Site,
    from: string,
): Promise<Record<string, number>> => {
    const result = await runRound({
        ...plan,
        addresses: [address],
        perSource: PER_ADDRESS,
        sites: [site],
        classes: [{ name: 'once', from, keep: 'whole', counts: false }],
        counts: [1],
        budget: SERVICE_BUDGET,
        warmups: 0,
        tag: '',
        firstId: 0,
    });
    return result.classes['once']?.statuses ?? {};
};

// n spread over `rounds` as evenly as can be: round r's share
const shareOf = (n: number, rounds: number, r: number): number => Math.floor(n / rounds) + (r < n % rounds ? 1 : 0);

// Makes the measurement: as many rounds as the plan's budget needs, each
// after a restart, then every sample looked up in the log.
export const measure = async (plan: Plan): Promise<Measured> => {
    const counting = plan.classes.filter((spec) => spec.counts);
    // each counting class gets an equal part of every site's budget a round
    const perSitePerClass = Math.floor(plan.budget / Math.max(counting.length, 1));
    if (perSitePerClass < 1) throw new Error('the budget is too small for the classes');
    const sitesOf = (spec: ClassSpec): number => spec.sites?.length ?? plan.sites.length;
    const rounds = Math.max(1, ...counting.map((spec) => Math.ceil(plan.perClass / (perSitePerClass * sitesOf(spec)))));
    const tag = `timing-${randomBytes(4).toString('hex')}`;
    const since = new Date(Date.now() - 2000).toISOString();
    const merged: Measured = {
        classes: Object.fromEntries(
            plan.classes.map((spec): [string, Timed] => [
                spec.name,
                {
                    us: [],
                    statuses: {},
                    ids: [],
                    opened: {},
                    answered: { comparison: 0, lockout: 0, other: 0, unseen: 0 },
                },
            ]),
        ),
        rounds,
        addresses: 0,
        requests: 0,
        fresh: 0,
        ms: 0,
        warm: {},
    };
    // the admin password's wrong guesses, all rounds together, for the log check
    let adminWrong = 0;
    let firstId = 0;
    for (let r = 0; r < rounds; r++) {
        await restart(plan.pinhole);
        if (plan.afterRestart !== undefined) await plan.afterRestart();
        const counts = plan.classes.map(() => shareOf(plan.perClass, rounds, r));
        const wrong = plan.classes.reduce((sum, spec, i) => sum + (spec.counts ? (counts[i] ?? 0) : 0), 0);
        const releases = plan.classes.reduce((sum, spec, i) => sum + (spec.release === true ? (counts[i] ?? 0) : 0), 0);
        // an address for the warm-up, one for every 9 wrong guesses at each
        // site (rounded up), one for a site's right guesses alone, and one
        // for every Release pressed
        const needed = 1 + Math.ceil(wrong / PER_ADDRESS) + 2 * plan.sites.length + releases;
        const where =
            plan.addresses !== undefined
                ? { addresses: plan.addresses }
                : { v6base: V6BASE, first: takeBlocks(plan.source, needed) };
        const result = await runRound({
            target: plan.target,
            carry: plan.carry,
            ...(plan.headers === undefined ? {} : { headers: plan.headers }),
            source: plan.source,
            ...where,
            perSource: PER_ADDRESS,
            sites: plan.sites,
            classes: plan.classes.map(forTimer),
            counts,
            budget: plan.budget,
            warmups: WARMUPS,
            tag,
            firstId,
        });
        firstId = result.nextId;
        for (const [name, timed] of Object.entries(result.classes)) {
            const into = merged.classes[name];
            if (into === undefined) continue;
            into.us.push(...timed.us);
            into.ids.push(...timed.ids);
            for (const [status, n] of Object.entries(timed.statuses))
                into.statuses[status] = (into.statuses[status] ?? 0) + n;
            for (const [status, n] of Object.entries(timed.opened))
                into.opened[status] = (into.opened[status] ?? 0) + n;
        }
        for (const [status, n] of Object.entries(result.warm)) merged.warm[status] = (merged.warm[status] ?? 0) + n;
        merged.addresses += result.addresses;
        merged.requests += result.requests;
        merged.fresh += result.fresh;
        merged.ms += result.ms;
        if (plan.carry === 'admin') adminWrong += wrong;
    }
    await checkAnswers(plan, merged, tag, since, adminWrong);
    return merged;
};

// ---- were the samples answered by the comparison? ----

// What Nginx Pinhole logs when it refuses an attempt without looking at it
// (REFUSAL_TEXT in lib/guesses.ts), or answers a wrong admin password late
// (middleware/admin_auth.ts).
const LOCKOUT =
    /Locked out after too many|Too many addresses are guessing|is slowing down logins|Failed admin login, answered after/;

interface LogLine {
    meta?: Record<string, unknown>;
    msg?: string[];
}

const logLines = async (which: PinholeKind, since: string): Promise<LogLine[]> => {
    const done = await docker('logs', '--since', since, which === 'main' ? MAIN_PINHOLE : HEADERS_PINHOLE);
    const lines: LogLine[] = [];
    for (const line of (done.stdout + done.stderr).split('\n')) {
        if (!line.startsWith('{')) continue;
        try {
            lines.push(JSON.parse(line) as LogLine);
        } catch {
            // not one of Nginx Pinhole's lines
        }
    }
    return lines;
};

const textOf = (line: LogLine): string => (line.msg ?? []).join(' ');

// Looks every sample up in the log by the number in its path, and counts how
// it was answered. The admin password's wrong guesses are logged without the
// path; they are counted by the timer's pool addresses, all classes together.
const checkAnswers = async (
    plan: Plan,
    measured: Measured,
    tag: string,
    since: string,
    adminWrong: number,
): Promise<void> => {
    const lines = await logLines(plan.pinhole, since);
    const byId = new Map<number, string[]>();
    const mark = new RegExp(`/${tag}-(\\d+)$`);
    for (const line of lines) {
        const where = line.meta?.['orig_path'] ?? line.meta?.['path'];
        if (typeof where !== 'string') continue;
        const found = mark.exec(where);
        if (found === null) continue;
        const id = Number(found[1]);
        byId.set(id, [...(byId.get(id) ?? []), textOf(line)]);
    }
    const pool = new Set(plan.addresses ?? []);
    const adminLines = lines
        .filter((line) => {
            const from = line.meta?.['remote_ip'];
            return typeof from === 'string' && pool.has(from);
        })
        .map(textOf)
        .filter((text) => text.startsWith('Failed admin login'));
    for (const spec of plan.classes) {
        const timed = measured.classes[spec.name];
        if (timed === undefined) continue;
        const answered = timed.answered;
        if (plan.carry === 'admin' && spec.counts) {
            // all the wrong passwords' lines together, shared out in proportion
            const plain = adminLines.filter((text) => spec.answeredBy.test(text) && !LOCKOUT.test(text)).length;
            const late = adminLines.filter((text) => LOCKOUT.test(text)).length;
            const share = adminWrong === 0 ? 0 : timed.us.length / adminWrong;
            answered.comparison = Math.round(Math.min(plain, adminWrong) * share);
            answered.lockout = Math.round(late * share);
            answered.unseen = Math.max(0, timed.us.length - answered.comparison - answered.lockout);
            const example = adminLines.find((text) => LOCKOUT.test(text));
            if (example !== undefined) answered.example = example;
            continue;
        }
        for (const id of timed.ids) {
            const texts = byId.get(id);
            if (texts === undefined) {
                answered.unseen++;
            } else if (texts.some((text) => LOCKOUT.test(text))) {
                answered.lockout++;
                answered.example ??= texts.join(' / ');
            } else if (texts.some((text) => spec.answeredBy.test(text))) {
                answered.comparison++;
            } else {
                answered.other++;
                answered.example ??= texts.join(' / ');
            }
        }
    }
};

// Throws unless every sample of every class was answered by the comparison
// it is meant to time, and every class has all its samples: a measurement
// that is not taken must fail, not pass.
export const expectTaken = (measured: Measured, perClass: Record<string, number>): void => {
    const problems: string[] = [];
    for (const [name, wanted] of Object.entries(perClass)) {
        const timed = measured.classes[name];
        if (timed?.us.length !== wanted) {
            problems.push(`"${name}" has ${timed?.us.length ?? 0} samples, not ${wanted}`);
            continue;
        }
        const { comparison, lockout, other, unseen, example } = timed.answered;
        if (comparison !== wanted) {
            problems.push(
                `"${name}": ${comparison} of ${wanted} answered by the comparison, ${lockout} by a lockout, ` +
                    `${other} otherwise, ${unseen} not in the log${example === undefined ? '' : ` (e.g. "${example}")`}`,
            );
        }
    }
    if (problems.length > 0) throw new Error(`the measurement was not taken: ${problems.join('; ')}`);
};

export const answeredFacts = (measured: Measured): string =>
    Object.entries(measured.classes)
        .map(
            ([name, { answered }]) =>
                `${name}: ${answered.comparison}/${answered.comparison + answered.lockout + answered.other + answered.unseen}`,
        )
        .join(', ');

// ---- statistics ----

const sorted = (values: number[]): number[] => [...values].sort((a, b) => a - b);
const quantile = (ordered: number[], q: number): number => {
    if (ordered.length === 0) return Number.NaN;
    const at = (ordered.length - 1) * q;
    const low = Math.floor(at);
    const high = Math.ceil(at);
    return (ordered[low] ?? 0) + ((ordered[high] ?? 0) - (ordered[low] ?? 0)) * (at - low);
};

// erfc, accurate to about 1e-7 relative (Numerical Recipes' erfcc), good far into the tail
const erfc = (x: number): number => {
    const z = Math.abs(x);
    const t = 1 / (1 + 0.5 * z);
    const r =
        t *
        Math.exp(
            -z * z -
                1.26551223 +
                t *
                    (1.00002368 +
                        t *
                            (0.37409196 +
                                t *
                                    (0.09678418 +
                                        t *
                                            (-0.18628806 +
                                                t *
                                                    (0.27886807 +
                                                        t *
                                                            (-1.13520398 +
                                                                t *
                                                                    (1.48851587 +
                                                                        t * (-0.82215223 + t * 0.17087277)))))))),
        );
    return x >= 0 ? r : 2 - r;
};

export interface Compared {
    a: string;
    b: string;
    n1: number;
    n2: number;
    median1: number;
    median2: number;
    iqr1: [number, number];
    iqr2: [number, number];
    // median of a less median of b, in microseconds
    difference: number;
    u: number;
    z: number;
    p: number;
    // Cliff's delta: P(a > b) - P(a < b)
    delta: number;
}

export const compare = (measured: { classes: Record<string, { us: number[] }> }, a: string, b: string): Compared => {
    const x = measured.classes[a]?.us ?? [];
    const y = measured.classes[b]?.us ?? [];
    const n1 = x.length;
    const n2 = y.length;
    // ranks of the pooled times, ties sharing the average rank
    const pooled = [...x.map((v) => ({ v, g: 0 })), ...y.map((v) => ({ v, g: 1 }))].sort((p, q) => p.v - q.v);
    let rankSum1 = 0;
    let tieTerm = 0;
    for (let i = 0; i < pooled.length;) {
        let j = i;
        while (j + 1 < pooled.length && pooled[j + 1]?.v === pooled[i]?.v) j++;
        const rank = (i + j) / 2 + 1;
        const size = j - i + 1;
        tieTerm += size ** 3 - size;
        for (let k = i; k <= j; k++) if (pooled[k]?.g === 0) rankSum1 += rank;
        i = j + 1;
    }
    const u = rankSum1 - (n1 * (n1 + 1)) / 2;
    const n = n1 + n2;
    const mean = (n1 * n2) / 2;
    const sd = Math.sqrt(((n1 * n2) / 12) * (n + 1 - tieTerm / (n * (n - 1))));
    const z = sd === 0 ? 0 : (u - mean) / sd;
    const p = Math.min(1, erfc(Math.abs(z) / Math.SQRT2));
    const sx = sorted(x);
    const sy = sorted(y);
    const median1 = quantile(sx, 0.5);
    const median2 = quantile(sy, 0.5);
    return {
        a,
        b,
        n1,
        n2,
        median1,
        median2,
        iqr1: [quantile(sx, 0.25), quantile(sx, 0.75)],
        iqr2: [quantile(sy, 0.25), quantile(sy, 0.75)],
        difference: median1 - median2,
        u,
        z,
        p,
        delta: n1 * n2 === 0 ? 0 : (2 * u) / (n1 * n2) - 1,
    };
};

export const P_LIMIT = 0.001;
export const leaks = (c: Compared): boolean => c.p < P_LIMIT;

const us = (value: number): string => `${value.toFixed(1)} µs`;
const pText = (p: number): string => (p < 1e-12 ? '< 1e-12' : p.toPrecision(2));

export const describe = (c: Compared): string =>
    `${c.a} (n=${c.n1}) median ${us(c.median1)} [IQR ${us(c.iqr1[0])}-${us(c.iqr1[1])}] vs ` +
    `${c.b} (n=${c.n2}) median ${us(c.median2)} [IQR ${us(c.iqr2[0])}-${us(c.iqr2[1])}]: ` +
    `difference ${c.difference >= 0 ? '+' : ''}${us(c.difference)}, U=${Math.round(c.u)}, z=${c.z.toFixed(2)}, ` +
    `p=${pText(c.p)}, Cliff's delta=${c.delta.toFixed(3)} -> ${leaks(c) ? 'TOLD APART' : 'not told apart'}`;

// Every class answered as it must (a refusal is a refusal), or the run is void.
export const statusesOf = (measured: Measured, name: string): Record<string, number> =>
    measured.classes[name]?.statuses ?? {};

export const onlyStatus = (measured: Measured, name: string, status: number): boolean => {
    const statuses = statusesOf(measured, name);
    return Object.keys(statuses).length === 1 && (statuses[String(status)] ?? 0) > 0;
};

export const runFacts = (measured: Measured): string =>
    `${measured.requests} requests in ${measured.rounds} rounds (a restart before each), from ` +
    `${measured.addresses} addresses in ${(measured.ms / 1000).toFixed(0)} s ` +
    `(${(measured.requests / (measured.ms / 1000)).toFixed(0)} a second), ${measured.fresh} on a fresh connection`;

// The raw times of a run, kept in lab/.state for a closer look.
export const keep = (name: string, measured: Measured): void => {
    fs.mkdirSync(STATE_DIR, { recursive: true });
    fs.writeFileSync(path.join(STATE_DIR, `timing-${name}.json`), JSON.stringify(measured));
};

// The smallest constant shift of `base`'s own times that this test would
// have told apart from `base` with a chance of 80%: what a pass is worth.
// The shift whose delta is (z for p/2 + z for 80%) standard errors of delta
// under no difference, found by halving.
export const detectableShift = (measured: Measured, base: string): number => {
    const times = measured.classes[base]?.us ?? [];
    const n = times.length;
    if (n < 2) return Number.NaN;
    const wanted = (3.29 + 0.84) * Math.sqrt((2 * n + 1) / (3 * n * n));
    const deltaAt = (shift: number): number =>
        compare({ classes: { a: { us: times.map((v) => v + shift) }, b: { us: times } } }, 'a', 'b').delta;
    let low = 0;
    let high = 1;
    while (deltaAt(high) < wanted && high < 1e6) high *= 2;
    for (let i = 0; i < 30; i++) {
        const middle = (low + high) / 2;
        if (deltaAt(middle) < wanted) low = middle;
        else high = middle;
    }
    return high;
};

// ---- the classes of guess ----

// What the comparisons log (middleware/verify_key.ts, middleware/verify_invite.ts).
const NO_MATCH = /No keys matched\. Rejected\./;
const IN_USE = /Key is being used by IP .+\. Rejected\./;

// For a key (or a password): a guess sharing nothing with it, one sharing its
// first half, one sharing all but the last character, all as long as the key;
// and, on the sites named, the key held by someone else (refused all the same
// by key isolation; a right guess does not count towards the lockout).
export const keyClasses = (rightOn: number[] | false): ClassSpec[] => [
    { name: 'wrong from the first character', from: 'key', keep: 'none', counts: true, answeredBy: NO_MATCH },
    { name: 'right first half', from: 'key', keep: 'half', counts: true, answeredBy: NO_MATCH },
    { name: 'right but for the last character', from: 'key', keep: 'butLast', counts: true, answeredBy: NO_MATCH },
    ...(rightOn === false
        ? []
        : [
              {
                  name: 'the right key',
                  from: 'held',
                  keep: 'whole' as const,
                  counts: false,
                  sites: rightOn,
                  answeredBy: IN_USE,
              },
          ]),
];

// For an invite: a token that is no invite's, one that is a pending invite's
// but for its last character, and the whole token of a revoked invite (which
// is found, then refused like a wrong key).
export const inviteClasses = (): ClassSpec[] => [
    { name: 'unknown token', from: 'pending', keep: 'none', counts: true, answeredBy: NO_MATCH },
    {
        name: 'pending token but for the last character',
        from: 'pending',
        keep: 'butLast',
        counts: true,
        answeredBy: NO_MATCH,
    },
    {
        name: 'revoked token',
        from: 'revoked',
        keep: 'whole',
        counts: true,
        answeredBy: /Invite is revoked\..*No keys matched\. Rejected\./,
    },
];

// Pending invites opened and released, and unknown tokens, for the record.
export const redeemClasses = (): ClassSpec[] => [
    {
        name: 'pending token, Release pressed',
        from: 'pending',
        keep: 'whole',
        counts: false,
        release: true,
        answeredBy: /Invite redeemed, IP added\./,
    },
    { name: 'unknown token', from: 'pending', keep: 'none', counts: true, answeredBy: NO_MATCH },
];

// ---- judging ----

// Checks that every sample was answered by the comparison it is meant to
// time and that each class got only the status it must, notes how the run
// went and how every class compares with `base`, and throws when one of the
// `mustNotLeak` classes is told apart from `base`: a guess that is wrong only
// further along being slower or quicker than one wrong from the start is what
// would let someone find a secret a character at a time.
export const judge = (
    note: (text: string) => void,
    measured: Measured,
    base: string,
    expected: Record<string, number>,
    mustNotLeak: string[],
    perClass: number,
): Compared[] => {
    note(runFacts(measured));
    note(`answered by the comparison (from the log): ${answeredFacts(measured)}`);
    expectTaken(measured, Object.fromEntries(Object.keys(expected).map((name) => [name, perClass])));
    for (const [name, status] of Object.entries(expected)) {
        const statuses = statusesOf(measured, name);
        if (!onlyStatus(measured, name, status)) {
            throw new Error(`"${name}" was answered ${JSON.stringify(statuses)}, not only ${status}: the run is void`);
        }
    }
    const compared = Object.keys(measured.classes)
        .filter((name) => name !== base)
        .map((name) => compare(measured, name, base));
    for (const one of compared) note(describe(one));
    note(`this run would have told apart a shift of about ${us(detectableShift(measured, base))} (80% of the time)`);
    const told = compared.filter((one) => mustNotLeak.includes(one.a) && leaks(one));
    if (told.length > 0) {
        throw new Error(`told apart by time: ${told.map((one) => `"${one.a}" from "${one.b}"`).join(', ')}`);
    }
    return compared;
};
