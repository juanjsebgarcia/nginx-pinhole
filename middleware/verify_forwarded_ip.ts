import type { AppHandler } from '../lib/context.ts';
import { normaliseIP } from '../lib/ip.ts';
import { isNetworkGateway } from '../lib/private_ip.ts';
import type { Clock } from '../lib/time.ts';

// how often the warning about a gateway address is repeated
export const GATEWAY_WARNING_EVERY_MS = 60 * 60 * 1000;

export const verifyForwardedIP = (now: Clock): AppHandler => {
    let warnedAt: number | undefined;
    return (_req, res) => {
        const { logger } = res.locals;
        const ip = normaliseIP(res.locals.forwardedIP);
        if (!ip) {
            // Without a real client address every visitor would share one
            // whitelist entry, so this must fail closed.
            res.statusCode = 403;
            logger.error('Missing or invalid X-Forwarded-For. Check the proxy config. Rejected.');
            res.end();
            return;
        }
        res.locals.forwardedIP = ip;
        logger.addMeta('forwarded_ip', ip);

        // Visitors that all arrive as the gateway of the proxy's own network
        // share one address, and one login lets all of them in. Said once
        // after a start and then once an hour, not on every request.
        if (isNetworkGateway(ip, normaliseIP(res.locals.remoteIP))) {
            const nowMs = now();
            if (warnedAt === undefined || nowMs - warnedAt >= GATEWAY_WARNING_EVERY_MS || nowMs < warnedAt) {
                warnedAt = nowMs;
                logger.warn(
                    `X-Forwarded-For is ${ip}, the gateway of the proxy's own network: something in front of the proxy (often Docker's userland proxy, for IPv6 visitors) hides the visitors' addresses, and one login would let all of them in. See "Docker and IPv6" in docs/proxy-setup.md.`,
                );
            }
        }
    };
};
