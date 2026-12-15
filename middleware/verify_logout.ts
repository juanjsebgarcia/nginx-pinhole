import type { AppHandler } from '../lib/context.ts';
import { policyOf, whitelistOf } from '../lib/context.ts';
import { entryExpired } from '../lib/expiry.ts';
import type { InviteStore } from '../lib/invites.ts';
import { logoutAllowed } from '../lib/login_attempt.ts';
import type { Clock } from '../lib/time.ts';

// `?LOGOUT` takes the visitor's address off the list. Only a page the visitor
// opens from the service's own domain, or directly, can do that: asked by a
// page of another site (an <img>, a fetch(), a link) it is ignored and the
// request goes on as a plain visit (lib/login_attempt.ts).
//
// An address let in by an invite can release that invite again from the same
// address until the invite's access ends (docs/invites.md), so logging out
// does not use the invite up.
export const verifyLogout =
    (now: Clock, invites: InviteStore | undefined): AppHandler =>
    (req, res) => {
        if (policyOf(res).accessKeys.length === 0) return;

        const { logger, visitorKey, forwardedIP } = res.locals;
        if (visitorKey.toLowerCase() !== 'logout') return;

        if (!logoutAllowed(req.headers)) {
            logger.queue('Logout ignored: it was not opened as a page of this site.');
            res.locals.visitorKey = '';
            res.locals.visitorTOTP = '';
            return;
        }

        logger.queue('Logout used.');
        const whitelist = whitelistOf(res);
        const entry = whitelist.get(forwardedIP);
        if (whitelist.delete(forwardedIP)) {
            logger.elevate('notice');
            logger.queue('IP deleted.');
            // an entry whose idle timeout is already over has ended by itself
            const nowMs = now();
            const invite = entry?.inviteId === undefined ? undefined : invites?.get(entry.inviteId);
            if (invite && entry && !entryExpired(entry, nowMs, 0, 0)) invite.loggedOutAt = nowMs;
            // saved before the answer, so that a restart cannot let the address back in
            if (!res.locals.saveNow()) {
                logger.elevate('error');
                logger.queue(
                    'The logout could not be saved: a restart before the next successful write would undo it.',
                );
            }
            res.locals.alerts.logout(res.locals.storeName, entry?.label, forwardedIP);
        } else {
            logger.queue('IP not found.');
        }
        res.statusCode = 403;
        logger.debug('Rejected.');
        res.end();
    };
