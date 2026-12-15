import fs from 'node:fs';
import type { IncomingMessage } from 'node:http';
import { AdminGuard, MAX_WAITING, adminAuth } from '../middleware/admin_auth.ts';
import { adminDelete } from '../middleware/admin_delete.ts';
import {
    CREATE_ROUTE,
    LINK_ROUTE,
    NEW_ROUTE,
    RELINK_ROUTE,
    REVOKE_ROUTE,
    adminInviteCreate,
    adminInviteRevoke,
    adminInviteRelink,
    inviteLinkPage,
    inviteNewPage,
} from '../middleware/admin_invites.ts';
import {
    activityPage,
    keysPage,
    overviewPage,
    sitePage,
    sitesPage,
    visitorPage,
    invitesRoute,
} from '../middleware/admin_pages.ts';
import { SETUP_CHECK_ROUTE, SETUP_ROUTE, adminSetupCheck, setupPage } from '../middleware/admin_setup.ts';
import {
    RESET_TRAFFIC_CONFIRM_ROUTE,
    RESET_TRAFFIC_ROUTE,
    TEST_ALERT_ROUTE,
    adminResetTraffic,
    adminResetTrafficConfirm,
    adminTestAlert,
    statusPage,
} from '../middleware/admin_status.ts';
import { adminLanguage, adminLive, adminTheme, adoptCookies } from '../middleware/admin_theme.ts';
import { ActivityLog, recordActivity, siteOf } from './activity.ts';
import { loadResources, servicesAddress } from './admin_html.ts';
import type { Theme } from './admin_html.ts';
import type { AdminContext } from './admin_model.ts';
import { DEFAULT_LOCALE } from './i18n.ts';
import type { Locale } from './i18n.ts';
import { History } from './history.ts';
import { verifyAddWhitelist } from '../middleware/verify_add_whitelist.ts';
import { verifyAttempt } from '../middleware/verify_attempt.ts';
import { verifyCheckWhitelist } from '../middleware/verify_check_whitelist.ts';
import { verifyExclusions } from '../middleware/verify_exclusions.ts';
import { verifyForwardedIP } from '../middleware/verify_forwarded_ip.ts';
import { verifyGeoIP } from '../middleware/verify_geoip.ts';
import { verifyGetPolicy } from '../middleware/verify_get_policy.ts';
import { verifyInvite } from '../middleware/verify_invite.ts';
import { RELEASE_ROUTE, releasePage } from '../middleware/release_page.ts';
import { verifyKey } from '../middleware/verify_key.ts';
import { verifyLockout } from '../middleware/verify_lockout.ts';
import { verifyLogout } from '../middleware/verify_logout.ts';
import { verifyProbe } from '../middleware/verify_probe.ts';
import { verifyProxyHeaders } from '../middleware/verify_proxy_headers.ts';
import { verifySelectWhitelist } from '../middleware/verify_select_whitelist.ts';
import { verifyTOTP } from '../middleware/verify_totp.ts';
import { noAlerts } from './alerts.ts';
import type { Alerter } from './alerts.ts';
import type { AppResponse, WhitelistStore } from './context.ts';
import { parseRange } from './cidr.ts';
import { createCountryLookup } from './geo.ts';
import { NO_LABEL } from './traffic.ts';
import type { TrafficCounter } from './traffic.ts';
import type { PolicyProvider } from './policy.ts';
import { ProbeStore } from './probes.ts';
import { DEFAULT_PROXY_FACTS } from './snippets.ts';
import { NO_STORE } from './invite_release.ts';
import type { ProxyFacts } from './snippets.ts';
import { Router } from './router.ts';
import { InviteStore } from './invites.ts';
import { KeyHasher, keyDigest } from './keys.ts';
import { LinkShelf } from './link_shelf.ts';
import { Store } from './store.ts';
import { readGeoipMonth } from './status.ts';
import type { StatusInfo } from './status.ts';
import type { Clock } from './time.ts';
import { formatTimestamp } from './time.ts';
import { StructLogger } from './structLogger.ts';
import { newGuessGuard } from './guesses.ts';
import { randomToken, tokenChecker } from './tokens.ts';
import { createTOTP } from './totp.ts';
import { adminHostname } from './settings.ts';

const countryOf = createCountryLookup(fs.readFileSync('./dbip-country-lite.mmdb'));

loadResources(fs.readFileSync('./static/admin.css', 'utf8'), fs.readFileSync('./static/admin.js', 'utf8'));

type AppRouter = Router<AppResponse>;

// Every answer of the admin port starts with these, so that one that is not a
// page (a refusal, a 404, an error, a redirect) is plain text that no browser
// sniffs or runs, and that nothing can frame. A page replaces the type and the
// policy with its own (sendPage in lib/admin_html.ts).
export const ADMIN_HEADERS: Readonly<Record<string, string>> = {
    'Content-Type': 'text/plain; charset=utf-8',
    'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
    'Referrer-Policy': 'no-referrer',
    'Cache-Control': 'no-store',
};

// Every answer of /verify and /release starts with these. An answer is about
// one visitor at one moment: a cache in the proxy (an inherited proxy_cache)
// or anywhere else that kept a 200 would hand it to the next visitor.
export const VERIFY_HEADERS: Readonly<Record<string, string>> = {
    'Cache-Control': NO_STORE,
};

// The most connections the admin port holds open at once. A password that
// waits (middleware/admin_auth.ts) holds its connection; this bounds what
// guessing can take of the process's file descriptors, which /verify needs,
// and leaves room beyond the waiting ones for the owner.
export const ADMIN_MAX_CONNECTIONS = 2 * MAX_WAITING;

// The verify app, with the admin app (when there is one) attached.
// `persistence` is the state database: the caller starts its saving.
export type App = AppRouter & { admin?: AppRouter; persistence: Store };

// Builds the app. `policyProvider(req, whitelistName)` returns the rules a
// /verify request is judged by (see lib/policy.ts). When `adminPassword` is
// given, the admin pages are built as a second app in `app.admin`, to be
// served on their own port; otherwise there are no admin pages at all.
// `alerts` receives the events worth a notification (lib/alerts.ts); the
// default does nothing. `traffic`, when given, counts the bytes nginx reports
// per visitor and key, and the admin page shows them (lib/traffic.ts).
// `statusInfo` is what the admin Status page shows and only the entry point
// knows (lib/status.ts). `proxy` is what is known about how the proxy reaches
// Nginx Pinhole, for the snippets the admin pages offer (lib/snippets.ts). `stateFile` is
// where the state database is kept (lib/store.ts); without it the database is
// in memory and a restart loses everything. `adminHostnames`, when given, are
// the only Host names the admin port answers to (ADMIN_HOSTNAMES).
export const createApp = (
    logLevel: string,
    policyProvider: PolicyProvider,
    adminPassword?: string,
    now: Clock = Date.now,
    alertSender: Alerter = noAlerts(),
    stateFile?: string,
    traffic?: TrafficCounter,
    defaultTheme: Theme = 'auto',
    statusInfo: StatusInfo = {},
    proxy: ProxyFacts = DEFAULT_PROXY_FACTS,
    defaultLanguage: Locale = DEFAULT_LOCALE,
    adminHostnames: readonly string[] | null = null,
): App => {
    const startedAt = now();
    const whitelistStore: WhitelistStore = new Map();
    // What the admin pages draw: the activity feed is fed by the same calls
    // that raise the alerts, and the charts by the traffic log (or, without
    // it, by the requests /verify allows). Only kept in memory when there are
    // admin pages; the state database gets the traffic either way.
    const activity = adminPassword ? new ActivityLog(now) : undefined;
    const history = adminPassword ? new History(now, { upload: traffic?.upload ?? false }) : undefined;
    // The setup checker is part of the admin pages: without them nothing is
    // recorded and /verify has no extra step.
    const probes = adminPassword ? new ProbeStore(now) : undefined;
    const alerts = activity ? recordActivity(alertSender, activity, now) : alertSender;
    const guesses = newGuessGuard(now);
    // The one place where the provider's known secrets reach the logger, so
    // every logger of every request (verify, admin, bad request) hides them.
    const newLogger = () => new StructLogger(logLevel, () => formatTimestamp(now()), policyProvider.secrets);

    // Everything that is kept is loaded from the state database now, and the
    // caller starts the saving. A database that cannot be used throws, so the
    // app does not start.
    const keyHasher = new KeyHasher();
    // the digests the presented keys are compared with, made once now
    for (const site of policyProvider.siteNames ?? []) policyProvider.lookup?.(site)?.accessKeys.forEach(keyDigest);
    // Invites need to know their sites in advance, which only the config file does.
    const invites = policyProvider.lookup ? new InviteStore(now) : undefined;
    const persistence = new Store({
        store: whitelistStore,
        now,
        hasher: keyHasher,
        keys: policyProvider.configuredKeys ?? [],
        logger: newLogger(),
        ...(stateFile === undefined ? {} : { file: stateFile }),
        ...(invites ? { invites } : {}),
        ...(policyProvider.lookup ? { lookup: policyProvider.lookup } : {}),
        ...(activity ? { activity } : {}),
        ...(history ? { history } : {}),
        ...(traffic ? { traffic } : {}),
    });
    // The traffic log can name any site (UDP can be spoofed). The history in
    // memory forgets the least used; the database only takes sites that exist,
    // so that made-up names cannot fill it.
    const { lookup } = policyProvider;
    const knownSite = lookup ? (site: string) => lookup(site) !== null : (site: string) => whitelistStore.has(site);
    traffic?.attach(whitelistStore, (site, label, bytes, up, ip) => {
        history?.add(siteOf(site), label, 1, bytes, up);
        if (knownSite(site)) persistence.count(siteOf(site), label, ip, 1, bytes, up);
    });
    persistence.load();

    // stuff common to all routes of both apps
    const addCommonHandlers = (app: AppRouter) => {
        app.use(null, (req, res) => {
            const logger = newLogger();
            const remoteIP = req.socket.remoteAddress;
            logger.addMeta('remote_ip', remoteIP);
            res.locals = {
                url: new URL(req.url ?? '', 'http://ignore.this'),
                logger,
                remoteIP,
                whitelistStore,
                alerts,
                saveNow: () => persistence.saveNow(),
                forwardedIP: '',
                originalURI: '',
                storeName: '',
                queryText: '',
                visitorKey: '',
                visitorTOTP: '',
                ipCountryCode: '',
            };
        });
    };

    const rejectOtherMethods =
        ({ post, head }: { post?: RegExp; head?: RegExp } = {}): ((req: IncomingMessage, res: AppResponse) => void) =>
        (req, res) => {
            const { pathname } = res.locals.url;
            if (req.method === 'POST' && post?.test(pathname)) return;
            // node:http sends the headers of a HEAD answer and leaves out its body
            if (req.method === 'HEAD' && head?.test(pathname)) return;
            if (req.method !== 'GET') {
                res.locals.logger.error(`Unsupported method "${req.method ?? ''}" attempt.`);
                res.statusCode = 405;
                res.end('METHOD NOT ALLOWED');
            }
        };

    // fallback handlers for unknown routes and uncaught errors
    const addFallbackHandlers = (app: AppRouter) => {
        app.use(null, (req, res) => {
            res.locals.logger.addMeta('path', res.locals.url.pathname, true);
            res.locals.logger.error('Route not found.');
            res.statusCode = 404;
            res.end('NOT FOUND');
        });
        // (handlers with three parameters are the error handlers)
        app.use(null, (_error: unknown, req: IncomingMessage, res: AppResponse) => {
            res.locals.logger.addMeta('path', res.locals.url.pathname, true);
            res.locals.logger.crit('Server error.');
            res.statusCode = 500;
            res.end('FATAL ERROR');
        });
    };

    // the router answers 400 itself when a URL or Host header cannot be parsed
    const routerOptions = {
        onBadRequest: (req: IncomingMessage) => {
            const logger = newLogger();
            logger.addMeta('remote_ip', req.socket.remoteAddress);
            logger.error('Unparsable request URL or Host header.');
        },
    };

    // ---- the verify app: what the reverse proxy talks to ----
    const app: App = Object.assign(new Router<AppResponse>({ ...routerOptions, headers: VERIFY_HEADERS }), {
        persistence,
    });
    addCommonHandlers(app);
    // nginx's error_page keeps a HEAD a HEAD on its way to /release, so a HEAD of
    // an invite link must get the same answer there as a GET, not a 405
    const releaseRoute = new RegExp(`^${RELEASE_ROUTE}/?$`);
    app.use(null, rejectOtherMethods({ head: releaseRoute }));

    // liveness probe for the container health check: bare on purpose, and
    // logged at debug only because Docker polls it every few seconds
    app.use(/^\/healthz$/, (_req, res) => {
        res.locals.logger.debug('Health check.');
        res.statusCode = 200;
        res.end('OK');
    });

    // explicit approve/reject routes, for reference/testing
    app.use(/^\/approve\/?$/, (_req, res) => {
        res.locals.logger.info('Explicit approve.');
        res.statusCode = 200;
        res.end('APPROVED');
    });
    app.use(/^\/reject\/?$/, (_req, res) => {
        res.locals.logger.info('Explicit reject.');
        res.statusCode = 403;
        res.end('REJECTED');
    });

    // the page of an invite link, which nginx asks for when /verify answers 401
    app.use(releaseRoute, releasePage(now, invites, policyProvider));

    app.use(
        /^\/verify\/?$/,
        // the charts of the admin pages count the requests that were let
        // through; with traffic accounting on, nginx's log does that instead
        (_req, res) => {
            if (traffic) return;
            res.once('finish', () => {
                if (res.statusCode !== 200) return;
                const { forwardedIP, whitelist, storeName } = res.locals;
                const entry = whitelist?.get(forwardedIP);
                const label = entry && (entry.label ?? entry.keyHint ?? NO_LABEL);
                history?.add(siteOf(storeName), label, 1, 0);
                persistence.count(siteOf(storeName), label, entry && forwardedIP, 1, 0, 0);
            });
        },
        // what the proxy tells us about the visitor
        (req, res) => {
            const first = (name: string) => req.headersDistinct[name]?.[0] ?? '';
            res.locals.forwardedIP = first('x-forwarded-for');
            res.locals.logger.addMeta('forwarded_ip', res.locals.forwardedIP);
            res.locals.logger.addMeta('host', first('x-forwarded-host'));
            res.locals.originalURI = first('x-original-uri');
        },
        // only records what the proxy sent; see the file for what it must never do
        ...(probes ? [verifyProbe(now, probes, policyProvider, countryOf)] : []),
        verifyProxyHeaders,
        verifyForwardedIP(now),
        verifyGetPolicy(policyProvider),

        verifyExclusions(parseRange),
        verifyGeoIP(countryOf),

        verifySelectWhitelist,
        verifyLogout(now, invites),
        // a query that is not an attempt to log in is judged as a plain visit
        // from here on: never compared with the keys, never counted
        verifyAttempt,
        verifyCheckWhitelist(now),
        // after the whitelist check, so that only attempts to log in can be
        // refused: addresses already let in, and visits that present nothing, pass
        verifyLockout(guesses),
        // an invite link replaces the TOTP and key checks
        verifyInvite(now, invites, guesses),
        // TOTP is part of logging in, so it comes after the whitelist check:
        // an IP that is already whitelisted is not asked for a code again
        verifyTOTP(createTOTP, guesses),
        verifyKey(now, keyHasher, guesses),
        verifyAddWhitelist(now),

        (_req, res) => {
            res.statusCode = 200;
            res.locals.logger.debug('Allowed.');
            res.end();
        },
    );
    addFallbackHandlers(app);

    // ---- the admin app: separate port, always behind a password ----
    if (adminPassword && activity && history && probes) {
        const admin = new Router<AppResponse>({ ...routerOptions, headers: ADMIN_HEADERS });
        const csrfToken = randomToken();
        const postRoutes =
            /^\/admin\/(delete|theme|language|live|setup-check|invites\/(create|revoke|relink)|status\/(test-alert|reset-traffic(\/confirm)?))\/?$/;
        const isValidToken = tokenChecker(csrfToken);
        const ctx: AdminContext = {
            now,
            store: whitelistStore,
            policyProvider,
            invites,
            persistent: persistence.persistent,
            traffic,
            history,
            activity,
            probes,
            proxy,
            hasher: keyHasher,
            countryOf,
            csrfToken,
            isValidToken,
            linkShelf: new LinkShelf(now),
            defaultTheme,
            defaultLanguage,
            alerts,
            persistence,
            status: {
                info: statusInfo,
                startedAt,
                passwordLength: adminPassword.trim().length,
                geoipMonth: readGeoipMonth(),
            },
        };

        admin.server.maxConnections = ADMIN_MAX_CONNECTIONS;
        addCommonHandlers(admin);
        // Before the password is asked for: a page of another site that a
        // name of its own has been pointed at this address (DNS rebinding)
        // gets no admin sign-in prompt to show under that name.
        if (adminHostnames) {
            admin.use(null, (req, res) => {
                const host = req.headers.host ?? '';
                const name = host === '' ? undefined : adminHostname(new URL(`http://${host}`).hostname);
                if (name !== undefined && adminHostnames.includes(name)) return;
                res.locals.logger.addMeta('host', host.slice(0, 100), true);
                res.locals.logger.info('Admin request for a host name not in ADMIN_HOSTNAMES.');
                res.statusCode = 421;
                res.end('MISDIRECTED REQUEST');
            });
        }
        admin.use(null, rejectOtherMethods({ post: postRoutes }));
        admin.use(null, adminAuth(tokenChecker(adminPassword), new AdminGuard(now), activity));
        admin.use(null, adoptCookies(ctx));
        // the plain addresses, and the old overview, lead to the overview
        admin.use(/^\/(admin|admin\/whitelist)?\/?$/, (_req, res) => {
            if (res.locals.url.pathname === '/admin/') return;
            res.statusCode = 303;
            res.setHeader('Location', '/admin/');
            res.end();
        });
        admin.use(/^\/admin\/$/, overviewPage(ctx));
        // the pages of the services were under /admin/sites: bookmarks keep working
        admin.use(/^\/admin\/sites(?:\/[^/]+)?\/?$/, (_req, res) => {
            res.statusCode = 301;
            res.setHeader('Location', servicesAddress(res.locals.url));
            res.end();
        });
        admin.use(/^\/admin\/services\/?$/, sitesPage(ctx));
        admin.use(/^\/admin\/services\/[^/]+\/?$/, sitePage(ctx));
        admin.use(/^\/admin\/visitor\/?$/, visitorPage(ctx));
        admin.use(/^\/admin\/keys\/?$/, keysPage(ctx));
        admin.use(/^\/admin\/activity\/?$/, activityPage(ctx));
        admin.use(/^\/admin\/invites\/?$/, invitesRoute(ctx));
        admin.use(/^\/admin\/status\/?$/, statusPage(ctx));
        admin.use(new RegExp(`^${TEST_ALERT_ROUTE}/?$`), adminTestAlert(ctx));
        admin.use(new RegExp(`^${RESET_TRAFFIC_ROUTE}/?$`), adminResetTraffic(ctx));
        admin.use(new RegExp(`^${RESET_TRAFFIC_CONFIRM_ROUTE}/?$`), adminResetTrafficConfirm(ctx));
        admin.use(/^\/admin\/theme\/?$/, adminTheme(ctx));
        admin.use(/^\/admin\/language\/?$/, adminLanguage(ctx));
        admin.use(/^\/admin\/live\/?$/, adminLive(ctx));
        admin.use(/^\/admin\/delete\/?$/, adminDelete(ctx));
        admin.use(new RegExp(`^${SETUP_ROUTE}/?$`), setupPage(ctx));
        admin.use(new RegExp(`^${SETUP_CHECK_ROUTE}/?$`), adminSetupCheck(ctx));
        admin.use(new RegExp(`^${NEW_ROUTE}/?$`), inviteNewPage(ctx));
        admin.use(new RegExp(`^${CREATE_ROUTE}/?$`), adminInviteCreate(ctx));
        admin.use(new RegExp(`^${LINK_ROUTE}/?$`), inviteLinkPage(ctx));
        admin.use(new RegExp(`^${REVOKE_ROUTE}/?$`), adminInviteRevoke(ctx));
        admin.use(new RegExp(`^${RELINK_ROUTE}/?$`), adminInviteRelink(ctx));
        addFallbackHandlers(admin);

        app.admin = admin;
    }

    return app;
};
