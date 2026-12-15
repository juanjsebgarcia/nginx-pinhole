import type { IncomingHttpHeaders } from 'node:http';
import type { Policy } from './policy.ts';

// What makes a query string an attempt to log in (docs/how-it-works.md,
// "What counts as a wrong key"). A key, a TOTP code or an invite token
// travels as the whole query, `?KEY` or `?KEY:CODE`. Apps put their own
// queries on their own requests (`/Items?SortBy=Name&Limit=50`), and a
// household whose access has timed out sends plenty of them before anyone
// opens a link again. Those must not count as wrong keys, or the household is
// locked out of logging in by its own TV.
//
// A query that is not an attempt is not read as a secret at all: it is
// neither compared with the keys and invites nor counted, and the request is
// judged as a visit that presents nothing. That is what keeps the rule from
// being a way around the lockout: every header here is the client's to
// choose, so a guess that is not counted must also never be able to match.
// Every query that can match a key or an invite is therefore an attempt.

// Keys shorter than this get a warning at start-up. Below it the shortest key
// of the service sets the bar instead, so that every key can still be used.
export const MIN_ATTEMPT_LENGTH = 16;

const one = (headers: IncomingHttpHeaders, name: string): string => {
    const value = headers[name];
    return (Array.isArray(value) ? (value[0] ?? '') : (value ?? '')).trim().toLowerCase();
};

// Whether the browser says the request opens a page: a link followed, an
// address typed, a form sent. A fetch(), an image, a script or a frame says
// otherwise (Fetch Metadata: Sec-Fetch-Mode and Sec-Fetch-Dest). A client that
// sends no Fetch Metadata (an older browser, a TV or phone app, curl) is taken
// at its word that it opens a page.
export const opensPage = (headers: IncomingHttpHeaders): boolean => {
    const mode = one(headers, 'sec-fetch-mode');
    const dest = one(headers, 'sec-fetch-dest');
    return (mode === '' || mode === 'navigate') && (dest === '' || dest === 'document');
};

// Whether the request was started by a page of another site (Sec-Fetch-Site:
// cross-site): anything outside the registrable domain of the service, such
// as a page the household happens to be reading. "same-site" is another host
// of the same domain, which is the owner's own.
export const fromAnotherSite = (headers: IncomingHttpHeaders): boolean =>
    one(headers, 'sec-fetch-site') === 'cross-site';

// Whether a `?LOGOUT` is to be honoured: only when the visitor opens it, from
// the service's own domain or directly (a bookmark, an address typed, a link
// in an app). A page elsewhere could otherwise log the household out with an
// <img> tag, as often as it liked.
export const logoutAllowed = (headers: IncomingHttpHeaders): boolean => opensPage(headers) && !fromAnotherSite(headers);

const shortestKey = (policy: Policy): number =>
    policy.accessKeys.reduce((shortest, { key }) => Math.min(shortest, key.length), MIN_ATTEMPT_LENGTH);

// Why a query that presents something is not read as a secret, or null when it is.
export type NotAnAttempt = 'shape' | 'not-a-page';

// `query` is the visitor's query without its `?`; `key` and `code` are the
// two parts of it as /verify reads them.
//
// A query is read as a secret when the request opens a page (see opensPage)
// and the query looks like `KEY` or `KEY:CODE`:
//
// - at most one `:`;
// - no `&` and no `=`, the separators of an app's `name=value&name=value`,
//   unless a key of the service has that character itself;
// - the part before the `:` is empty (a code alone, `?:123456`) or at least
//   as long as the shortest key of the service, and never needs to be longer
//   than MIN_ATTEMPT_LENGTH. Invite tokens are 43 characters, so they always are.
export const notAnAttempt = (
    query: string,
    key: string,
    code: string,
    policy: Policy,
    headers: IncomingHttpHeaders,
): NotAnAttempt | null => {
    if (key === '' && code === '') return null;
    if (!opensPage(headers)) return 'not-a-page';
    if (query.indexOf(':') !== query.lastIndexOf(':')) return 'shape';
    for (const separator of ['&', '=']) {
        if (query.includes(separator) && !policy.accessKeys.some(({ key: k }) => k.includes(separator))) {
            return 'shape';
        }
    }
    if (key !== '' && key.length < shortestKey(policy)) return 'shape';
    return null;
};
