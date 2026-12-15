import type { AppHandler } from '../lib/context.ts';
import { policyOf, whitelistOf } from '../lib/context.ts';
import { keyHint } from '../lib/keys.ts';
import { DEFAULT_FIXED_TIMEOUT, DEFAULT_SLIDING_TIMEOUT } from '../lib/policy.ts';
import { isPrivateIP } from '../lib/private_ip.ts';
import type { Clock } from '../lib/time.ts';

export const verifyAddWhitelist =
    (now: Clock): AppHandler =>
    (_req, res) => {
        if (policyOf(res).accessKeys.length === 0) return;

        const { logger, forwardedIP, visitorKey, keyHash, keyLabel, keyExpiresAt, ipCountryCode } = res.locals;
        // verifyKey sets it whenever it lets a visitor through to this step
        if (keyHash === undefined) throw new Error('key hash requested before the key was checked');
        const nowMs = now();
        whitelistOf(res).set(forwardedIP, {
            createdAt: nowMs,
            lastModifiedAt: nowMs,
            keyHash,
            keyHint: keyHint(visitorKey),
            ...(keyLabel === undefined ? {} : { label: keyLabel }),
            ...(keyExpiresAt === undefined ? {} : { keyExpiresAt }),
            countryCode: ipCountryCode,
        });
        logger.elevate('notice');
        logger.queue('IP added.');
        // A device at home can log in from a private address. Anyone else
        // can only arrive with one when something in front of the proxy
        // hides the visitors' own addresses, and then they all share it.
        if (isPrivateIP(forwardedIP)) {
            logger.warn(
                'Logged in from a private address. If this was not a device on your own network, something in front of the proxy hides the visitors\' addresses and one login lets all of them in: see "Docker and IPv6" in docs/proxy-setup.md.',
            );
        }

        // alerts: the key is passed on only to tell which key it was
        res.locals.alerts.login({
            site: res.locals.storeName,
            key: visitorKey,
            keyIndex: res.locals.keyIndex ?? -1,
            label: keyLabel,
            ip: forwardedIP,
            country: ipCountryCode,
            fixedTimeout: policyOf(res).fixedTimeout ?? DEFAULT_FIXED_TIMEOUT,
            slidingTimeout: policyOf(res).slidingTimeout ?? DEFAULT_SLIDING_TIMEOUT,
            ...(keyExpiresAt === undefined ? {} : { keyExpiresAt }),
        });
    };
