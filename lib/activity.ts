import { FAILURE_LIMIT, FAILURE_WINDOW_MS } from './alerts.ts';
import type { Alerter } from './alerts.ts';
import { Throttle, bucketOf } from './throttle.ts';
import type { Clock } from './time.ts';

// The feed on the admin "Activity" page: what happened, newest first. It is
// fed by the same calls that raise the alerts (see `recordActivity`), plus the
// few admin actions that have no alert, so there is one source of truth for
// "what happened". The list in memory is bounded; the state database keeps
// every event for longer (lib/store.ts is told about each one through
// `onChange`) and hands the latest back after a restart.

export const MAX_EVENTS = 500;
// repeats of the same failure within this time are one event with a count
const COALESCE_MS = 60 * 1000;
// At most this many new lines of failures start per COALESCE_MS. Beyond it,
// failures from addresses that have no line of their own yet are counted on
// one line per kind and site, without an address, so that guessing from many
// addresses cannot fill the feed.
export const MAX_FAILURE_LINES = 20;
const MAX_TEXT = 80;
// last logins are remembered per configured key; this only bounds a bad caller
const MAX_KEY_USES = 10000;

export type Severity = 'info' | 'notice' | 'warning' | 'alert';

export type ActivityKind =
    | 'login'
    | 'logout'
    | 'kick'
    | 'kick_all'
    | 'invite_created'
    | 'invite_redeemed'
    | 'invite_reuse'
    | 'invite_revoked'
    | 'invite_relinked'
    | 'failed_attempt'
    | 'lockout'
    | 'admin_login_failed'
    | 'admin_lockout'
    | 'test_alert_ok'
    | 'test_alert_failed'
    | 'traffic_reset';

export interface ActivityEvent {
    // 1, 2, 3 ... for as long as the process runs
    seq: number;
    at: number;
    kind: ActivityKind;
    severity: Severity;
    // the site's display name ("default" for the default whitelist)
    site?: string;
    ip?: string;
    // a key or invite label; never a key or token
    label?: string;
    country?: string;
    // how many times the same thing happened within a minute
    count: number;
}

export type NewActivity = Omit<ActivityEvent, 'seq' | 'at' | 'count' | 'severity'>;

const SEVERITY: Readonly<Record<ActivityKind, Severity>> = {
    login: 'info',
    logout: 'info',
    kick: 'notice',
    kick_all: 'notice',
    invite_created: 'info',
    invite_redeemed: 'info',
    invite_reuse: 'alert',
    invite_revoked: 'notice',
    invite_relinked: 'notice',
    failed_attempt: 'warning',
    lockout: 'alert',
    admin_login_failed: 'warning',
    admin_lockout: 'alert',
    test_alert_ok: 'info',
    test_alert_failed: 'warning',
    traffic_reset: 'notice',
};

// whether a word read back from the database names a kind of event this version knows
export const isActivityKind = (value: string): value is ActivityKind => Object.hasOwn(SEVERITY, value);
export const severityOf = (kind: ActivityKind): Severity => SEVERITY[kind];
const SEVERITIES: readonly string[] = ['info', 'notice', 'warning', 'alert'];
export const isSeverity = (value: string): value is Severity => SEVERITIES.includes(value);

// The failures: anyone can cause them, as many as they like. They are merged
// per address (IPv6 by /64) while they keep coming, limited in how many new
// lines they start, and are the first to go when the feed is full, so that a
// flood of them never pushes out a login, a kick, an invite or an alert.
export const FAILURE_KINDS: readonly ActivityKind[] = ['failed_attempt', 'admin_login_failed'];
export const isFailure = (kind: string): boolean => (FAILURE_KINDS as readonly string[]).includes(kind);

// The line a failure is counted on: one per kind, site and address, and one
// without an address (the summary of many).
const lineOf = (event: { kind: ActivityKind; site?: string | undefined; ip?: string | undefined }): string =>
    `${event.kind}\0${event.site ?? ''}\0${event.ip === undefined ? '*' : bucketOf(event.ip)}`;

const cut = (value: string | undefined): string | undefined => value?.slice(0, MAX_TEXT);

// "" is the default whitelist; the config and the pages call it "default"
export const siteOf = (storeName: string): string => storeName || 'default';

export class ActivityLog {
    readonly #now: Clock;
    readonly #max: number;
    readonly #events: ActivityEvent[] = [];
    readonly #keyUse = new Map<string, number>();
    // the line each failure is being counted on, while it is recent
    readonly #failureLines = new Map<string, ActivityEvent>();
    #linesSince = -Infinity;
    #newLines = 0;
    #seq = 0;
    // told about every event that is added, and again when a repeat is counted on it
    onChange: ((event: ActivityEvent) => void) | undefined;

    constructor(now: Clock, max = MAX_EVENTS) {
        this.#now = now;
        this.#max = max;
    }

    add(event: NewActivity): void {
        const at = this.#now();
        let summary = false;
        if (isFailure(event.kind)) {
            let line = this.#recentLine(lineOf(event), at);
            if (!line) {
                if (at - this.#linesSince >= COALESCE_MS || at < this.#linesSince) this.#newWindow(at);
                if (this.#newLines >= MAX_FAILURE_LINES) {
                    summary = true;
                    line = this.#recentLine(lineOf({ kind: event.kind, site: event.site }), at);
                }
            }
            if (line) {
                line.count++;
                line.at = at;
                line.seq = ++this.#seq;
                // the line moves up to where it happened last
                if (this.#events.at(-1) !== line) {
                    const index = this.#events.lastIndexOf(line);
                    if (index !== -1) this.#events.splice(index, 1);
                    this.#events.push(line);
                }
                this.onChange?.(line);
                return;
            }
            if (!summary) this.#newLines++;
        }
        const site = cut(event.site);
        const ip = summary ? undefined : cut(event.ip);
        const label = cut(event.label);
        const country = summary ? undefined : cut(event.country);
        const added: ActivityEvent = {
            seq: ++this.#seq,
            at,
            kind: event.kind,
            severity: SEVERITY[event.kind],
            ...(site === undefined ? {} : { site }),
            ...(ip === undefined ? {} : { ip }),
            ...(label === undefined ? {} : { label }),
            ...(country ? { country } : {}),
            count: 1,
        };
        this.#events.push(added);
        if (isFailure(added.kind)) this.#failureLines.set(lineOf(added), added);
        this.#trim();
        this.onChange?.(added);
    }

    // The line a failure of `line` is still counted on, if any.
    #recentLine(line: string, at: number): ActivityEvent | undefined {
        const found = this.#failureLines.get(line);
        if (found && at - found.at < COALESCE_MS && at >= found.at) return found;
        if (found) this.#failureLines.delete(line);
        return undefined;
    }

    // A new minute for counting new lines; the lines that have ended are forgotten.
    #newWindow(at: number): void {
        this.#linesSince = at;
        this.#newLines = 0;
        for (const [line, event] of this.#failureLines) {
            if (at - event.at >= COALESCE_MS || at < event.at) this.#failureLines.delete(line);
        }
    }

    // Keeps the feed within its size: the oldest failure goes first, and
    // other events only when there are no failures left in it. The newest
    // event always stays, so that a failure in a feed with no others still
    // shows (at the cost of one older event, once).
    #trim(): void {
        while (this.#events.length > this.#max) {
            const index = this.#events.findIndex(
                (event, position) => isFailure(event.kind) && position < this.#events.length - 1,
            );
            const [gone] = this.#events.splice(index === -1 ? 0 : index, 1);
            if (gone && this.#failureLines.get(lineOf(gone)) === gone) this.#failureLines.delete(lineOf(gone));
        }
    }

    // Puts back the events of an earlier run, oldest first, as they were; when
    // there are more than the feed holds, failures are left out first. It
    // returns each of them as it is now held, in the order given, so that a
    // repeat counted on one can be told to whoever keeps them.
    restore(events: readonly Omit<ActivityEvent, 'seq'>[]): ActivityEvent[] {
        const restored = events.map((event) => ({ ...event, seq: ++this.#seq }));
        this.#events.push(...restored);
        for (const event of restored) if (isFailure(event.kind)) this.#failureLines.set(lineOf(event), event);
        this.#trim();
        return restored;
    }

    // newest first
    recent(limit = this.#max): ActivityEvent[] {
        return this.#events.slice(-limit).reverse();
    }

    // the events about one address of one site, newest first
    forIp(site: string, ip: string, limit = 20): ActivityEvent[] {
        const found: ActivityEvent[] = [];
        for (let i = this.#events.length - 1; i >= 0 && found.length < limit; i--) {
            const event = this.#events[i];
            if (event?.ip === ip && (event.site === undefined || event.site === site)) found.push(event);
        }
        return found;
    }

    // when a configured key (site, position in its list) was last logged in with
    noteKeyUse(site: string, index: number, at = this.#now()): void {
        if (index < 0) return;
        const id = `${site}\0${index}`;
        this.#keyUse.delete(id);
        this.#keyUse.set(id, at);
        if (this.#keyUse.size > MAX_KEY_USES) {
            const oldest = this.#keyUse.keys().next();
            if (!oldest.done) this.#keyUse.delete(oldest.value);
        }
    }

    lastKeyUse(site: string, index: number): number | undefined {
        return this.#keyUse.get(`${site}\0${index}`);
    }

    // the newest login or invite redemption of a site
    lastLogin(site: string): ActivityEvent | undefined {
        for (let i = this.#events.length - 1; i >= 0; i--) {
            const event = this.#events[i];
            if (event?.site === site && (event.kind === 'login' || event.kind === 'invite_redeemed')) return event;
        }
        return undefined;
    }

    // moves when something is added, or when a failure is counted again
    get seq(): number {
        return this.#seq;
    }

    get size(): number {
        return this.#events.length;
    }
}

// An alerter that records what it is told in the activity log and then passes
// it on. The alert calls carry the key only to tell which one it was; nothing
// of it is kept here.
export const recordActivity = (inner: Alerter, log: ActivityLog, now: Clock): Alerter => {
    // counts failures like the alerter does, to tell which one starts a lockout
    const failures = new Throttle(now, FAILURE_LIMIT, FAILURE_WINDOW_MS);
    return {
        login: (alert) => {
            const site = siteOf(alert.site);
            log.add({
                kind: 'login',
                site,
                ip: alert.ip,
                label: alert.label ?? `key #${alert.keyIndex}`,
                country: alert.country,
            });
            log.noteKeyUse(site, alert.keyIndex);
            inner.login(alert);
        },
        failure: (ip, site) => {
            log.add({ kind: 'failed_attempt', site: siteOf(site), ip });
            if (failures.fail(ip)) log.add({ kind: 'lockout', site: siteOf(site), ip });
            inner.failure(ip, site);
        },
        adminLockout: (ip) => {
            log.add({ kind: 'admin_lockout', ip });
            inner.adminLockout(ip);
        },
        logout: (site, label, ip) => {
            log.add({ kind: 'logout', site: siteOf(site), ip, ...(label === undefined ? {} : { label }) });
            inner.logout(site, label, ip);
        },
        inviteCreated: (alert) => {
            log.add({ kind: 'invite_created', site: siteOf(alert.site), label: alert.label });
            inner.inviteCreated(alert);
        },
        inviteRedeemed: (alert) => {
            log.add({
                kind: 'invite_redeemed',
                site: siteOf(alert.site),
                ip: alert.ip,
                label: alert.label,
                country: alert.country,
            });
            inner.inviteRedeemed(alert);
        },
        inviteReuse: (alert) => {
            log.add({
                kind: 'invite_reuse',
                site: siteOf(alert.site),
                ip: alert.ip,
                label: alert.label,
                country: alert.country,
            });
            inner.inviteReuse(alert);
        },
        destinations: () => inner.destinations(),
        // the label is the destination's host: its path and token are secrets
        sendTest: async (kind) => {
            const outcome = await inner.sendTest(kind);
            if (outcome.status === 'sent') {
                log.add({ kind: outcome.result.ok ? 'test_alert_ok' : 'test_alert_failed', label: outcome.host });
            }
            return outcome;
        },
    };
};
