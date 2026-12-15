import type { ActivityLog } from '../lib/activity.ts';
import { PRODUCT_NAME } from '../lib/admin_html.ts';
import { FAILURE_LIMIT, FAILURE_WINDOW_MS } from '../lib/alerts.ts';
import { ipv6Prefix } from '../lib/cidr.ts';
import type { AppHandler } from '../lib/context.ts';
import { normaliseIP } from '../lib/ip.ts';
import { FailureCounter, bucketOf } from '../lib/throttle.ts';
import type { Clock } from '../lib/time.ts';

const USERNAME = 'admin';

// How guessing the admin password is slowed down. Every limit is about an
// address that has given wrong passwords; an address that has given none in
// the last FAILURE_WINDOW_MS has its password checked at once, so a guesser
// elsewhere can never lock the owner out.
//
// - After FAILURE_LIMIT wrong passwords from one address (IPv6: its /64), every
//   further password from it, right or wrong, is checked only after a delay:
//   1 s, then twice as long after each further wrong one, up to MAX_DELAY_MS.
//   The delay comes before the check, so a guesser cannot learn anything
//   sooner by giving up on slow answers. An IPv6 /56 or /48 from which
//   several /64s have failed is delayed as a whole, as on the verify side.
// - Once there have been GLOBAL_SLOW_AFTER wrong passwords from all addresses
//   together, every address that has given a wrong one waits at least
//   GLOBAL_DELAY_MS before each check.
// - At most MAX_WAITING_PER_ADDRESS passwords from one address, and
//   MAX_WAITING from all together, wait at a time; any more are answered 429
//   at once, unchecked. Waiting cannot then be spread over parallel requests,
//   nor tie up the process.
//
// What keeps the password from being guessed is still its length and that it
// is not a common one (lib/settings.ts); the delays make guessing slow and
// noisy.
export const MAX_DELAY_MS = 30_000;
export const GLOBAL_SLOW_AFTER = 10 * FAILURE_LIMIT;
export const GLOBAL_DELAY_MS = 5000;
export const MAX_WAITING_PER_ADDRESS = 2;
export const MAX_WAITING = 32;
const MAX_ADDRESSES = 10_000;

// IPv6 prefixes wider than /64, with the wrong passwords that delay each as a
// whole: at least 3 and 6 different /64s.
const PREFIX_LIMITS = [
    { bits: 56, limit: 3 * FAILURE_LIMIT },
    { bits: 48, limit: 6 * FAILURE_LIMIT },
] as const;

const bucketsOf = (ip: string): { name: string; limit: number }[] =>
    ip.includes(':')
        ? [
              { name: ipv6Prefix(ip, 64), limit: FAILURE_LIMIT },
              ...PREFIX_LIMITS.map(({ bits, limit }) => ({ name: ipv6Prefix(ip, bits), limit })),
          ]
        : [{ name: ip, limit: FAILURE_LIMIT }];

export type Wait = (ms: number) => Promise<void>;
const realWait: Wait = (ms) =>
    new Promise((resolve) => {
        setTimeout(resolve, ms).unref();
    });

// Counts wrong admin passwords per address and in all, says how long a
// password must wait before it is checked, and holds the count of those that
// are waiting.
export class AdminGuard {
    readonly #addresses: FailureCounter;
    readonly #all: FailureCounter;
    readonly #waiting = new Map<string, number>();
    #waitingAll = 0;
    readonly wait: Wait;

    constructor(now: Clock, wait: Wait = realWait) {
        // When the table is full of live counts a new address is treated as
        // one that has failed (see delayFor), rather than pushing out one
        // that is being delayed: a table that can be emptied by failing from
        // many fresh addresses would be no limit.
        this.#addresses = new FailureCounter(now, FAILURE_WINDOW_MS, MAX_ADDRESSES, 'refuse');
        this.#all = new FailureCounter(now, FAILURE_WINDOW_MS, 1, 'evict');
        this.wait = wait;
    }

    // How long a password from `ip` waits before it is checked: 0 for an
    // address without wrong passwords in the window.
    delayFor(ip: string): number {
        let delay = 0;
        let failed = false;
        for (const { name, limit } of bucketsOf(ip)) {
            const count = this.#addresses.count(name);
            // a full table: as an address that has failed, but no worse
            if (count === Infinity) return GLOBAL_DELAY_MS;
            if (count > 0 && limit === FAILURE_LIMIT) failed = true;
            if (count >= limit) delay = Math.max(delay, Math.min(1000 * 2 ** (count - limit), MAX_DELAY_MS));
        }
        if (failed && this.#all.count('') >= GLOBAL_SLOW_AFTER) delay = Math.max(delay, GLOBAL_DELAY_MS);
        return delay;
    }

    // Counts one wrong password. Returns true for the one that starts the
    // delays of its address, once per window.
    fail(ip: string): boolean {
        this.#all.add('');
        let alert = false;
        for (const { name, limit } of bucketsOf(ip)) {
            const count = this.#addresses.add(name);
            if (limit === FAILURE_LIMIT && count === FAILURE_LIMIT) alert = true;
        }
        return alert;
    }

    // Takes a waiting place for a password from `ip`; false when there is none.
    enter(ip: string): boolean {
        const bucket = bucketOf(ip);
        const waiting = this.#waiting.get(bucket) ?? 0;
        if (waiting >= MAX_WAITING_PER_ADDRESS || this.#waitingAll >= MAX_WAITING) return false;
        this.#waiting.set(bucket, waiting + 1);
        this.#waitingAll++;
        return true;
    }

    leave(ip: string): void {
        const bucket = bucketOf(ip);
        const waiting = (this.#waiting.get(bucket) ?? 1) - 1;
        if (waiting > 0) this.#waiting.set(bucket, waiting);
        else this.#waiting.delete(bucket);
        this.#waitingAll = Math.max(0, this.#waitingAll - 1);
    }

    // how many passwords are waiting now, from everyone
    get waiting(): number {
        return this.#waitingAll;
    }
}

export const adminAuth =
    (isValidPassword: (given: string) => boolean, guard: AdminGuard, activity: ActivityLog): AppHandler =>
    async (req, res) => {
        const { logger } = res.locals;
        // failures are counted per connecting address (the proxy's, when proxied)
        const client = normaliseIP(req.socket.remoteAddress) ?? '0.0.0.0';
        const challenge = (status: number, message: string) => {
            res.statusCode = status;
            res.setHeader('WWW-Authenticate', `Basic realm="${PRODUCT_NAME} admin", charset="UTF-8"`);
            res.setHeader('Cache-Control', 'no-store');
            res.end(message);
        };

        const header = req.headers.authorization ?? '';
        const encoded = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(header)?.[1];
        if (encoded === undefined) {
            challenge(401, 'AUTHENTICATION REQUIRED');
            return;
        }

        // An address that has been guessing waits before its password is
        // looked at, whatever the password is: the answer then takes as long
        // for the right one as for a wrong one.
        const delayMs = guard.delayFor(client);
        if (delayMs > 0) {
            if (!guard.enter(client)) {
                // logged at debug only: these cost nothing to send
                logger.debug('Admin password not checked: too many from this address are waiting.');
                res.statusCode = 429;
                res.setHeader('Retry-After', String(Math.ceil(delayMs / 1000)));
                res.end('TOO MANY REQUESTS');
                return;
            }
            try {
                await guard.wait(delayMs);
            } finally {
                guard.leave(client);
            }
        }

        const decoded = Buffer.from(encoded, 'base64').toString('utf8');
        const separator = decoded.indexOf(':');
        const username = separator === -1 ? '' : decoded.slice(0, separator);
        const password = separator === -1 ? '' : decoded.slice(separator + 1);
        // evaluate both so the answer takes the same time either way
        const passwordOK = isValidPassword(password);
        if (username === USERNAME && passwordOK) return;

        activity.add({ kind: 'admin_login_failed', ip: client });
        if (guard.fail(client)) {
            res.locals.alerts.adminLockout(client);
            logger.warn(
                `${FAILURE_LIMIT} wrong admin passwords from this address within ${FAILURE_WINDOW_MS / 60000} minutes: every further password from it is checked only after a delay.`,
            );
        }
        logger.warn(delayMs > 0 ? `Failed admin login (checked after ${delayMs / 1000} s).` : 'Failed admin login.');
        challenge(401, 'AUTHENTICATION FAILED');
    };
