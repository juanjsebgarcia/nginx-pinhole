import type { AppHandler, AppResponse } from '../lib/context.ts';
import { policyOf, whitelistOf } from '../lib/context.ts';
import { recordWrongSecret } from '../lib/guesses.ts';
import type { GuessGuard } from '../lib/guesses.ts';
import {
    NO_STORE,
    isPrefetch,
    isPreviewOrPrefetch,
    landingPath,
    sendReleasePage,
    visitorMethod,
} from '../lib/invite_release.ts';
import { inviteStatus, releasable } from '../lib/invites.ts';
import type { Invite, InviteStore } from '../lib/invites.ts';
import { DEFAULT_SLIDING_TIMEOUT } from '../lib/policy.ts';
import type { Policy } from '../lib/policy.ts';
import type { Clock } from '../lib/time.ts';

// Redeems an invite link (see docs/invites.md). It runs after the
// whitelist check, so an address that is already let in never gets here, and
// before the TOTP and key checks, which it replaces: a guest has no TOTP app,
// and the invite is itself the one-time secret. Geo rules and exclusions have
// already been applied; key isolation does not apply, as an invite is not a key.
//
// Opening a pending link does not redeem it: the answer is 401 with the page
// that has the Release button (lib/invite_release.ts), and only the POST that
// button sends redeems it. So a link previewer, a mail scanner or a browser
// fetching the page ahead of time cannot use a guest's invite up. A proxy that
// does not say what the visitor's request was (an nginx snippet from before
// the Release button) gets the old way: the first request that opens the link
// redeems it, unless it looks like a preview or a prefetch.
//
// A guest who logged out (`?LOGOUT`) can release the invite again the same
// way, from the address it is bound to, until its access ends.
//
// A link that has expired, was revoked, or whose access has ended is passed
// on, and the key check refuses it like any key that does not exist. A link
// opened from another address while its access lasts is refused here, and is
// the one case that raises the `invite_reuse` alert (not for a link previewer,
// which fetches a link it was shown whenever it likes).
export const verifyInvite =
    (now: Clock, invites: InviteStore | undefined, guesses: GuessGuard): AppHandler =>
    (req, res) => {
        if (!invites) return;
        const policy = policyOf(res);
        if (policy.accessKeys.length === 0) return;

        const { logger, forwardedIP, visitorKey, storeName, alerts } = res.locals;
        // invites exist only with a config file, where the whitelist name is the site's name
        const site = storeName;
        const invite = invites.findByToken(site, visitorKey);
        if (!invite) return;
        // whatever happens next, the token must not reach a log line
        logger.addScrubString(visitorKey);
        logger.addMeta('invite', invite.label, true);

        const status = inviteStatus(invite, now(), res.locals.whitelistStore);
        const method = visitorMethod(req);

        if (releasable(invite, status, forwardedIP)) {
            if (method === undefined) {
                // a proxy that passes no method: the link is redeemed by opening it
                if (isPreviewOrPrefetch(req.headers)) {
                    logger.notice('Invite link fetched by a link preview or ahead of time; not redeemed. Rejected.');
                    res.statusCode = 403;
                    res.end();
                    return;
                }
                if (!redeem(now, invite, policy, res)) return;
                logger.warn(
                    'Invite redeemed by opening its link: the proxy does not pass the request method (X-Original-Method), so there was no Release button. Copy the snippet again from the Setup page.',
                );
                res.statusCode = 200;
                res.end();
                return;
            }
            if (method.method !== 'POST' || isPrefetch(req.headers)) {
                logger.info('Invite link opened; it is used once Release is pressed.');
                sendReleasePage(req, res, 'ask', site, 401);
                return;
            }
            if (!redeem(now, invite, policy, res)) return;
            // The visitor goes on to the service without the token in the
            // address. Forward auth hands this answer on, so it can be the
            // redirect itself; nginx only takes 401 here, and its error_page
            // then asks /release, which sends the redirect.
            if (method.via === 'forwarded') {
                res.statusCode = 303;
                res.setHeader('Location', landingPath(res.locals.originalURI));
                res.setHeader('Cache-Control', NO_STORE);
                res.setHeader('Referrer-Policy', 'no-referrer');
                res.end();
            } else {
                res.statusCode = 401;
                res.end();
            }
            return;
        }

        if ((status === 'active' || status === 'loggedout') && invite.boundIp !== forwardedIP) {
            if (isPreviewOrPrefetch(req.headers)) {
                // a preview of a link that was already used is no attempt to use it
                logger.notice(`Invite is bound to IP ${invite.boundIp ?? ''}; a link preview fetched it. Rejected.`);
                res.statusCode = 403;
                res.end();
                return;
            }
            // someone else is holding a link that is bound to another network
            logger.warn(`Invite is bound to IP ${invite.boundIp ?? ''}. Rejected.`);
            recordWrongSecret(guesses, res);
            alerts.inviteReuse({
                site,
                label: invite.label,
                boundIp: invite.boundIp ?? '',
                ip: forwardedIP,
                country: res.locals.ipCountryCode,
            });
            res.statusCode = 403;
            res.end();
            return;
        }

        // expired, revoked, ended, or this very address after its access was
        // removed: not a way in. Say why in the log; the key check refuses it.
        logger.queue(`Invite is ${status}.`);
    };

// Binds a pending invite to the visitor's address and lets that address in,
// or lets the address of a guest who logged out back in until the access
// ends. Returns false, having answered, when that could not be saved.
const redeem = (now: Clock, invite: Invite, policy: Policy, res: AppResponse): boolean => {
    const { logger, forwardedIP, storeName: site, alerts } = res.locals;
    const nowMs = now();
    const whitelist = whitelistOf(res);
    // a guest who logged out releases it again for what is left of the access
    const again = invite.loggedOutAt;
    const sliding =
        invite.idle === 'none'
            ? undefined
            : invite.idle === 'default'
              ? (policy.slidingTimeout ?? DEFAULT_SLIDING_TIMEOUT)
              : invite.idle;
    if (again === undefined) {
        invite.redeemedAt = nowMs;
        invite.boundIp = forwardedIP;
        invite.accessEndsAt = nowMs + invite.accessMs;
    }
    delete invite.loggedOutAt;
    const accessEndsAt = invite.accessEndsAt ?? nowMs + invite.accessMs;
    whitelist.set(forwardedIP, {
        createdAt: nowMs,
        lastModifiedAt: nowMs,
        keyHash: invite.tokenHash,
        keyHint: '(invite)',
        label: `${invite.label} (invite)`,
        countryCode: res.locals.ipCountryCode,
        fixedTimeout: accessEndsAt - nowMs,
        ...(sliding === undefined ? {} : { slidingTimeout: sliding }),
        inviteId: invite.id,
    });
    // A redemption that is not on disk could be undone by a restart, and the
    // used link would then let a second network in. So it is saved before the
    // answer, and refused when it cannot be: the link stays pending and works
    // once the database can be written.
    if (!res.locals.saveNow()) {
        if (again === undefined) {
            delete invite.redeemedAt;
            delete invite.boundIp;
            delete invite.accessEndsAt;
        } else {
            invite.loggedOutAt = again;
        }
        whitelist.delete(forwardedIP);
        logger.error(
            'Invite not redeemed: it could not be saved. The link still works once the state database can be written. Rejected.',
        );
        res.statusCode = 503;
        res.end();
        return false;
    }
    logger.notice(
        again === undefined ? 'Invite redeemed, IP added.' : 'Invite released again after a logout, IP added.',
    );
    alerts.inviteRedeemed({
        site,
        label: invite.label,
        ip: forwardedIP,
        country: res.locals.ipCountryCode,
        accessEndsAt,
    });
    return true;
};
