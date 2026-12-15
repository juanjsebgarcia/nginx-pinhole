import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from 'node:http';
import { h } from './html.ts';
import { DEFAULT_LOCALE, i18n, negotiate } from './i18n.ts';
import { randomToken } from './tokens.ts';

// The guest's side of an invite (docs/invites.md, "Opening one"). Opening the
// link does not use it up: it shows a page with a Release button, and only the
// POST that button sends redeems the invite. Link previewers, mail scanners and
// browsers that fetch a page ahead of time only ever GET, so they cannot spend
// a guest's invite. That needs the proxy to say what the visitor's request
// was: the nginx snippet passes `$request_method` as X-Original-Method, and
// Caddy's and Traefik's forward auth send X-Forwarded-Method by themselves.
//
// The page itself comes from two places. Forward auth (Caddy, Traefik) hands
// the visitor whatever /verify answers when it is not a 2xx, so /verify's 401
// carries the page. nginx's auth_request throws that answer away, so the
// snippet's `error_page 401` fetches the same page from /release.

// The Cache-Control of every answer of /verify and /release: each is about one
// visitor at one moment, and no cache may keep it for another.
export const NO_STORE = 'no-store, private';

// The method of the visitor's own request, and which header said it; undefined
// when the proxy passes on no method (an nginx snippet of an earlier version).
export interface VisitorMethod {
    method: string;
    // 'original': nginx, whose auth_request only understands 2xx, 401 and 403
    // 'forwarded': forward auth that hands any other answer to the visitor
    via: 'original' | 'forwarded';
}

const firstLine = (req: IncomingMessage, name: string): string | undefined => {
    const value = req.headersDistinct[name]?.[0]?.trim();
    return value === undefined || value === '' ? undefined : value;
};

export const visitorMethod = (req: IncomingMessage): VisitorMethod | undefined => {
    const original = firstLine(req, 'x-original-method');
    if (original !== undefined) return { method: original.toUpperCase(), via: 'original' };
    const forwarded = firstLine(req, 'x-forwarded-method');
    if (forwarded !== undefined) return { method: forwarded.toUpperCase(), via: 'forwarded' };
    return undefined;
};

// The User-Agents of the services that fetch a link to draw a preview of it
// (chat apps, social networks, mail and link scanners) and of crawlers. None
// of them is a guest.
const PREVIEW_AGENTS =
    /bot\b|bot\/|crawler|spider|preview|facebookexternalhit|facebookcatalog|meta-externalagent|whatsapp\/|iframely|embedly|vkshare|google-safety|googleother|mediapartners|feedfetcher|proofpoint|mimecast|barracuda|scanner|headlesschrome|phantomjs|python-requests|go-http-client|wget\/|slurp|yandex|applebot|bytespider|ms-office|microsoft office/i;

const headerText = (headers: IncomingHttpHeaders, name: string): string => {
    const value = headers[name];
    return (Array.isArray(value) ? value.join(',') : (value ?? '')).toLowerCase();
};

// Whether a request is a page fetched ahead of time, or for something other
// than showing it, by the browser's own Fetch Metadata and Speculation Rules
// headers: a person pressing a button sends none of these. Headers a browser
// does not send (an old browser, a TV app) count for nothing either way.
export const isPrefetch = (headers: IncomingHttpHeaders): boolean => {
    const one = (name: string): string => headerText(headers, name);
    if (/prefetch|prerender/.test(one('sec-purpose'))) return true;
    if (/prefetch|preview/.test(one('purpose')) || /prefetch|preview/.test(one('x-purpose'))) return true;
    if (one('x-moz').includes('prefetch')) return true;
    const mode = one('sec-fetch-mode');
    if (mode !== '' && mode !== 'navigate') return true;
    const dest = one('sec-fetch-dest');
    return dest !== '' && dest !== 'document';
};

// The same, or the User-Agent of a link previewer or crawler. The User-Agent
// is only asked when the request is not a press of Release: an app's own
// browser may name the app, and a guest pressing the button in it must not be
// turned away for that.
export const isPreviewOrPrefetch = (headers: IncomingHttpHeaders): boolean =>
    isPrefetch(headers) || PREVIEW_AGENTS.test(headerText(headers, 'user-agent'));

// Where the browser goes once the invite is released: the path the link was
// opened at, without the token. Only a plain path of the same site; anything
// else is the site's root.
export const landingPath = (originalURI: string): string => {
    let path: string;
    try {
        path = new URL(originalURI.startsWith('/') ? `http://ignore.this${originalURI}` : originalURI).pathname;
    } catch {
        return '/';
    }
    return /^\/(?![/\\])[A-Za-z0-9._~!$&'()*+,;=:@%/-]*$/.test(path) ? path : '/';
};

export type ReleaseView = 'ask' | 'refused';

// The page a guest sees: "ask" holds the Release button, "refused" says the
// link cannot be used. It names the service and nothing else of the invite: the
// label is the owner's word for the guest, not the guest's business. The form
// has no action, so it posts to the address it was opened at, token included:
// the token never has to be put into the page. In the language the browser
// asks for, and as strict as the admin pages: no script at all.
export const sendReleasePage = (
    req: IncomingMessage,
    res: ServerResponse,
    view: ReleaseView,
    site: string,
    status: number,
): void => {
    const i = i18n(negotiate(req.headers['accept-language']) ?? DEFAULT_LOCALE);
    const { t } = i;
    const nonce = randomToken();
    res.statusCode = status;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader(
        'Content-Security-Policy',
        `default-src 'none'; style-src 'nonce-${nonce}'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
    );
    res.setHeader('X-Content-Type-Options', 'nosniff');
    // the address holds the token: no page it leads to may learn it
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Cache-Control', NO_STORE);
    res.setHeader('X-Robots-Tag', 'noindex, nofollow');
    res.setHeader('Content-Language', i.locale);
    const title = view === 'ask' ? t('release.title', { site }) : t('release.refused.title');
    const body =
        view === 'ask'
            ? h`<p>${t('release.body')}</p>
<form method="post"><button type="submit">${t('release.button')}</button></form>`
            : h`<p>${t('release.refused.body')}</p>`;
    res.end(
        h`<!DOCTYPE html>
<html lang="${i.locale}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${title}</title>
<style nonce="${nonce}">
body { font: 1.1rem/1.5 system-ui, sans-serif; max-width: 32rem; margin: 3rem auto; padding: 0 1rem; color: #1b1f23; background: #fff; }
h1 { font-size: 1.5rem; }
button { font: inherit; font-weight: 600; padding: 0.75rem 2rem; border: 0; border-radius: 0.5rem; background: #81d4b8; color: #0b2b22; cursor: pointer; }
button:focus-visible { outline: 3px solid #0b2b22; outline-offset: 2px; }
@media (prefers-color-scheme: dark) { body { color: #e6e6e6; background: #121417; } }
</style>
</head>
<body>
<main>
<h1>${title}</h1>
${body}
</main>
</body>
</html>
`.value,
    );
};
