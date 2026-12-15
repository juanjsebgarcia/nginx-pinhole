// Times requests that carry a secret, one after another, for the timing
// scenarios (lab/attacks/timing-*.ts), run inside the `timer` container that
// lab/faults/timing.yaml adds:
//
//   node /lab/timer.ts '<one JSON round>'
//
// and it prints one JSON result: for every class of guess, how long each
// answer took (in microseconds, from sending the request to the last byte of
// the answer), which statuses came back, and the number each request carried
// in its path, by which lab/lib/timing.ts finds the log line Nginx Pinhole
// wrote for it.
//
// One run of this is one round of a measurement: as many guesses as Nginx
// Pinhole's limits let through between two restarts (lab/lib/timing.ts says
// which). The guesses of all classes are shuffled together and sent one at a
// time, never two at once, so that whatever slows the lab down slows every
// class alike. Each guess is made fresh here from the class's recipe, so the
// round stays small: which secret of the site, and how much of it to keep.
//
// Nginx Pinhole locks an address out after 10 wrong guesses in 10 minutes,
// counted by its IPv6 /64, /56 and /48 alike, so every address here is in a
// /48 of its own and makes at most `perSource` wrong guesses: either named in
// X-Forwarded-For (straight to Nginx Pinhole) or connected from (through a
// proxy, or to the admin port).
//
// Runs in node:24-alpine, so it uses nothing but the standard library.
import { randomInt } from 'node:crypto';
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';

// The lab's caps (docs/development.md, "Resource caps"): one connection at a
// time here, and never more than this many requests a second.
const MAX_PER_SECOND = 150;
const MAX_REQUESTS = 20000;

// A service Nginx Pinhole knows, and the secrets of it a guess can be made from.
interface Site {
    // the name asked about on /verify (straight to Nginx Pinhole)
    site?: string;
    // the host name of a visit through a proxy (Host and TLS name)
    host?: string;
    secrets: Record<string, string>;
}

interface ClassSpec {
    name: string;
    // which of the site's secrets the guess is made from
    from: string;
    // how much of it is kept: none (wrong from the first character), the first
    // half, all but the last character, or all of it (the secret itself); the
    // character after the kept part is always wrong, the rest random
    keep: 'none' | 'half' | 'butLast' | 'whole';
    // whether a guess of this class counts towards the lockout (a wrong one does)
    counts: boolean;
    // the sites a guess of this class may go to (all of them when absent)
    sites?: number[];
    // an invite link opened as a guest opens it: the page with the Release
    // button (not timed), then the press of the button (timed)
    release?: boolean;
}

interface Round {
    target: { scheme: 'http' | 'https'; host: string; port: number };
    // how the guess is carried: in X-Original-URI to /verify (as a proxy
    // would ask), in the address of a visit through a proxy, or as the admin
    // password
    carry: 'verify' | 'visit' | 'admin';
    // more headers on every request (header-mode policy)
    headers?: Record<string, string>;
    // where the guesses come from: named in X-Forwarded-For, or connected from
    source: 'xff' | 'bind';
    // the addresses to use, or the /48s to take them from (see addressAt)
    addresses?: string[];
    v6base?: string;
    first?: number;
    perSource: number;
    sites: Site[];
    classes: ClassSpec[];
    // how many guesses of each class this round sends
    counts: number[];
    // how many wrong guesses one site may take this round
    budget: number;
    // requests that present nothing, sent first and not kept: they open the
    // way after a restart and give the code time to warm up
    warmups: number;
    // what every path carries, and the number of this round's first request
    // (an empty tag: none)
    tag: string;
    firstId: number;
    // the least time between the starts of two requests
    gapMs: number;
}

const ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';
const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

const pick = (alphabet: string, not?: string): string => {
    for (;;) {
        const c = alphabet[randomInt(alphabet.length)] ?? 'x';
        if (c !== not) return c;
    }
};

// a guess of the class: kept prefix, one wrong character, random rest
const guessOf = (spec: ClassSpec, site: Site): string => {
    const secret = site.secrets[spec.from];
    if (secret === undefined) throw new Error(`a site has no secret "${spec.from}" for "${spec.name}"`);
    if (spec.keep === 'whole') return secret;
    const keep = spec.keep === 'none' ? 0 : spec.keep === 'half' ? Math.floor(secret.length / 2) : secret.length - 1;
    // stay inside the secret's own alphabet, so only the content differs
    const alphabet = /^[\w-]+$/.test(secret) && /[A-Z_]/.test(secret) ? B64URL : ALPHABET;
    let guess = secret.slice(0, keep) + pick(alphabet, secret[keep]);
    while (guess.length < secret.length) guess += pick(alphabet);
    return guess;
};

const shuffle = <T>(items: T[]): T[] => {
    for (let i = items.length - 1; i > 0; i--) {
        const j = randomInt(i + 1);
        [items[i], items[j]] = [items[j] as T, items[i] as T];
    }
    return items;
};

// The nth address of the round: from its list, or the first address of the
// nth /48 handed to it, so that no two addresses share a /48 (nor a /56 or a
// /64) and no wider lockout can add their wrong guesses up.
const addressAt = (round: Round, n: number): string => {
    if (round.addresses !== undefined) {
        const found = round.addresses[n % round.addresses.length];
        if (found === undefined) throw new Error('the round has no addresses');
        return found;
    }
    const block = (round.first ?? 0) + n;
    if (round.v6base === undefined || block > 0xffff) throw new Error('no address left for the round');
    return `${round.v6base}:${block.toString(16)}::1`;
};

interface Answer {
    status: number;
    us: number;
    reused: boolean;
}

interface Guess {
    index: number;
    site: number;
}

const sleep = (ms: number): Promise<void> =>
    new Promise((resolve) => {
        setTimeout(resolve, ms);
    });

// What a browser sends when a person opens a page or presses a form's button.
const NAVIGATION = { 'Sec-Fetch-Dest': 'document', 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-User': '?1' };

const main = async (): Promise<void> => {
    const round = JSON.parse(process.argv[2] ?? '{}') as Round;
    const total = round.counts.reduce((sum, n) => sum + n, 0);
    if (!Number.isInteger(total) || total < 1 || total > MAX_REQUESTS) throw new Error(`refusing ${total} requests`);
    if (!(round.perSource >= 1 && round.perSource <= 9)) throw new Error('perSource must be 1 to 9: 10 is a lockout');
    const gapMs = Math.max(round.gapMs, 1000 / MAX_PER_SECOND);
    const secure = round.target.scheme === 'https';
    const ca = secure ? fs.readFileSync('/certs/ca.crt') : undefined;

    // every guess of every class goes to one site, in turn among the sites
    // the class may use, so that each class meets every site as often
    const perSite = round.sites.map((): Guess[] => []);
    const wrongAt = round.sites.map(() => 0);
    for (const [index, spec] of round.classes.entries()) {
        const sites = spec.sites ?? round.sites.map((_, n) => n);
        const turn = randomInt(sites.length);
        for (let j = 0; j < (round.counts[index] ?? 0); j++) {
            const site = sites[(j + turn) % sites.length] ?? 0;
            perSite[site]?.push({ index, site });
            if (spec.counts) wrongAt[site] = (wrongAt[site] ?? 0) + 1;
        }
    }
    const over = wrongAt.findIndex((n) => n > round.budget);
    if (over !== -1) throw new Error(`site ${over} would get ${wrongAt[over]} wrong guesses, over ${round.budget}`);

    // each site's guesses shuffled and dealt out to addresses, none getting
    // more than perSource that count; the addresses of all sites then take
    // their turns in a random order. Through a proxy an address keeps to one
    // site, as its connection names one host.
    const batches: Guess[][] = [];
    for (const guesses of perSite) {
        let batch: Guess[] = [];
        let counting = 0;
        for (const guess of shuffle(guesses)) {
            // a released invite lets its address in: nothing more may come from it
            if (round.classes[guess.index]?.release === true) {
                batches.push([guess]);
                continue;
            }
            const counts = round.classes[guess.index]?.counts ?? true;
            if (counts && counting === round.perSource) {
                batches.push(batch);
                batch = [];
                counting = 0;
            }
            batch.push(guess);
            if (counts) counting++;
        }
        if (batch.length > 0) batches.push(batch);
    }
    shuffle(batches);

    const results = round.classes.map(
        (): { us: number[]; statuses: Record<string, number>; ids: number[]; opened: Record<string, number> } => ({
            us: [],
            statuses: {},
            ids: [],
            opened: {},
        }),
    );
    const warm: Record<string, number> = {};
    let lastStart = 0;
    let fresh = 0;
    let requests = 0;
    let id = round.firstId;
    const began = Date.now();

    const send = async (
        agent: http.Agent,
        site: Site,
        path: string,
        headers: Record<string, string>,
        method = 'GET',
    ): Promise<Answer> => {
        const wait = lastStart + gapMs - performance.now();
        if (wait > 0) await sleep(wait);
        lastStart = performance.now();
        requests++;
        return new Promise((resolve, reject) => {
            const started = process.hrtime.bigint();
            const options = {
                host: round.target.host,
                port: round.target.port,
                method,
                path,
                headers,
                agent,
                ...(secure ? { ca, servername: site.host } : {}),
            };
            const req = (secure ? https : http).request(options, (res) => {
                res.on('data', () => undefined);
                res.on('end', () => {
                    resolve({
                        status: res.statusCode ?? 0,
                        us: Number(process.hrtime.bigint() - started) / 1000,
                        reused: req.reusedSocket,
                    });
                });
            });
            req.setTimeout(15000, () => req.destroy(new Error('no answer within 15 s')));
            req.on('error', reject);
            req.end();
        });
    };

    // The request for one guess (none: a request that presents nothing). Its
    // path carries the round's tag and the request's own number, which Nginx
    // Pinhole logs (only the path, never the query that holds the guess).
    const request = (
        site: Site,
        guess: string | undefined,
        address: string,
        method?: 'GET' | 'POST',
    ): { path: string; headers: Record<string, string> } => {
        const headers: Record<string, string> = { ...(round.headers ?? {}) };
        // (no tag: a plain `/`, for a login that goes on to the service)
        const mark = round.tag === '' ? '/' : `/${round.tag}-${id}`;
        id++;
        const query = guess === undefined ? '' : `?${guess}`;
        if (round.carry === 'verify') {
            headers['X-Forwarded-For'] = address;
            headers['X-Original-URI'] = `${mark}${query}`;
            // as the nginx snippet passes the visitor's method on
            if (method !== undefined) headers['X-Original-Method'] = method;
            return { path: site.site === undefined ? '/verify' : `/verify?${site.site}`, headers };
        }
        if (round.carry === 'visit') {
            if (site.host !== undefined) headers['Host'] = site.host;
            if (method !== undefined) Object.assign(headers, NAVIGATION);
            if (method === 'POST') headers['Content-Type'] = 'application/x-www-form-urlencoded';
            return { path: `${mark}${query}`, headers };
        }
        if (guess !== undefined) headers['Authorization'] = `Basic ${Buffer.from(`admin:${guess}`).toString('base64')}`;
        return { path: `/admin/timing-probe${mark}`, headers };
    };

    const newAgent = (address: string | undefined): http.Agent => {
        const options = { keepAlive: true, maxSockets: 1, ...(address === undefined ? {} : { localAddress: address }) };
        return secure ? new https.Agent(options) : new http.Agent(options);
    };

    // straight to Nginx Pinhole the address is only a header: one connection does
    let shared = round.source === 'xff' ? newAgent(undefined) : undefined;

    // the warm-up, from the round's first address, on its own connection
    {
        const site = round.sites[0];
        if (site === undefined) throw new Error('the round has no sites');
        const address = addressAt(round, 0);
        const agent = shared ?? newAgent(address);
        for (let n = 0; n < round.warmups; n++) {
            const { path, headers } = request(site, undefined, address);
            const answer = await send(agent, site, path, headers);
            warm[answer.status] = (warm[answer.status] ?? 0) + 1;
        }
        if (shared === undefined) agent.destroy();
    }

    for (const [n, batch] of batches.entries()) {
        // address 0 opened the warm-up; the guesses start at 1
        const address = addressAt(round, n + 1);
        const site = round.sites[batch[0]?.site ?? 0];
        if (site === undefined) continue;
        const agent = shared ?? newAgent(address);
        // a request that presents nothing opens the connection (and warms it)
        // and never counts towards the lockout
        if (shared === undefined) {
            const opening = request(site, undefined, address);
            await send(agent, site, opening.path, opening.headers);
        }
        for (const { index, site: siteIndex } of batch) {
            const spec = round.classes[index];
            const result = results[index];
            const at = round.sites[siteIndex];
            if (spec === undefined || result === undefined || at === undefined) continue;
            const guess = guessOf(spec, at);
            if (spec.release === true) {
                const page = request(at, guess, address, 'GET');
                const opened = await send(agent, at, page.path, page.headers, 'GET');
                result.opened[opened.status] = (result.opened[opened.status] ?? 0) + 1;
            }
            const sample = request(at, guess, address, spec.release === true ? 'POST' : undefined);
            result.ids.push(id - 1);
            // straight to /verify the request is a GET, as nginx's auth subrequest
            // is, and X-Original-Method says what the visitor's was
            const press = spec.release === true && round.carry === 'visit';
            const answer = await send(agent, at, sample.path, sample.headers, press ? 'POST' : 'GET');
            if (!answer.reused) fresh++;
            result.us.push(Math.round(answer.us * 10) / 10);
            result.statuses[answer.status] = (result.statuses[answer.status] ?? 0) + 1;
        }
        if (shared === undefined) agent.destroy();
        // a long run on one connection is renewed now and then, as a browser's would be
        if (shared !== undefined && n % 500 === 499) {
            shared.destroy();
            shared = newAgent(undefined);
            const opening = request(site, undefined, address);
            await send(shared, site, opening.path, opening.headers);
        }
    }
    shared?.destroy();

    process.stdout.write(
        JSON.stringify({
            classes: Object.fromEntries(round.classes.map((spec, i) => [spec.name, results[i]])),
            warm,
            addresses: batches.length + 1,
            requests,
            fresh,
            ms: Date.now() - began,
            nextId: id,
        }),
    );
};

main().catch((error: unknown) => {
    process.stdout.write(JSON.stringify({ error: error instanceof Error ? error.message : String(error) }));
    process.exitCode = 1;
});
