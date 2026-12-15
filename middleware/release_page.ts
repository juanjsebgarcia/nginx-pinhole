import type { AppHandler } from '../lib/context.ts';
import { NO_STORE, landingPath, sendReleasePage } from '../lib/invite_release.ts';
import { inviteStatus, releasable } from '../lib/invites.ts';
import type { InviteStore } from '../lib/invites.ts';
import { normaliseIP } from '../lib/ip.ts';
import type { PolicyProvider } from '../lib/policy.ts';
import { RELEASE_PATH } from '../lib/snippets.ts';
import type { Clock } from '../lib/time.ts';

export const RELEASE_ROUTE = RELEASE_PATH;

// the query string of the visitor's URL as the proxy passed it on, read as /verify reads it
const searchOf = (uri: string): string => {
    try {
        return new URL(uri.startsWith('/') ? `http://ignore.this${uri}` : uri).search;
    } catch {
        return '';
    }
};
const SITE_NAME = /^[a-zA-Z0-9]*$/;

// The guest's page of an invite, for nginx: its auth_request drops the page
// that /verify's 401 carries, so the snippet's `error_page 401` asks for it
// here (lib/snippets.ts). It changes nothing and counts nothing: the invite
// is only ever redeemed by /verify, with every rule of the service applied.
//
// - a pending invite, or one whose guest logged out, opened again from the
//   address it is bound to: the page with the Release button
// - an invite this very address has just released: on to the service, without
//   the token in the address (the answer to the POST of Release, through nginx)
// - anything else: the page that says the link cannot be used, which tells
//   nobody why
export const releasePage =
    (now: Clock, invites: InviteStore | undefined, policyProvider: PolicyProvider): AppHandler =>
    (req, res) => {
        const { logger, url } = res.locals;
        logger.addMeta('RELEASE', true);
        const requested = url.search.substring(1);
        const site = SITE_NAME.test(requested) ? (policyProvider.canonicalName?.(requested) ?? requested) : '';
        const refuse = () => {
            logger.info('Invite page: the link cannot be used.');
            sendReleasePage(req, res, 'refused', site, 403);
        };
        if (!invites || site === '' || !policyProvider.lookup?.(site)) {
            refuse();
            return;
        }

        const forwarded = req.headersDistinct['x-forwarded-for'] ?? [];
        const ip = forwarded.length === 1 ? normaliseIP(forwarded[0]) : null;
        const originalURI = req.headersDistinct['x-original-uri']?.[0] ?? '';
        const token = /^\?([^:]*)/.exec(searchOf(originalURI))?.[1] ?? '';
        if (token !== '') logger.addScrubString(token);
        const invite = ip === null ? undefined : invites.findByToken(site, token);
        if (!invite) {
            refuse();
            return;
        }
        logger.addMeta('invite', invite.label, true);
        const status = inviteStatus(invite, now(), res.locals.whitelistStore);
        if (ip !== null && releasable(invite, status, ip)) {
            logger.debug('Invite page: waiting for Release.');
            sendReleasePage(req, res, 'ask', site, 401);
            return;
        }
        if (status === 'active' && invite.boundIp === ip) {
            logger.debug('Invite page: released, on to the service.');
            res.statusCode = 303;
            res.setHeader('Location', landingPath(originalURI));
            res.setHeader('Cache-Control', NO_STORE);
            res.setHeader('Referrer-Policy', 'no-referrer');
            res.end();
            return;
        }
        refuse();
    };
