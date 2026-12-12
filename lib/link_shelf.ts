import { randomToken } from './tokens.ts';
import type { Clock } from './time.ts';

// Makes the pages that show an invite's link safe to reload. A POST that makes
// an invite or a new link does not answer with the link: it puts the link here
// under a random id and redirects to the page that shows it (POST, redirect,
// GET). That page takes the link off the shelf as it shows it, so a reload, or
// Back and Forward, shows "already shown" rather than making another invite or
// another link.
//
// Each form that can make one carries a value of its own ("once"). A form sent
// a second time (a double click, Back and Send again) is led to what the first
// sending made instead of making something else.
//
// The token is kept here in memory only, for minutes at most, and never
// written anywhere.

export interface ShelvedLink {
    inviteId: string;
    token: string;
    kind: 'created' | 'relinked';
    // false: the new link could not be saved in the state database
    saved: boolean;
    // the access time was typed in as a custom one, and is shown as such
    customAccess: boolean;
}

export const LINK_TTL_MS = 10 * 60 * 1000;
export const FORM_TTL_MS = 60 * 60 * 1000;
const MAX_LINKS = 50;
const MAX_FORMS = 500;

// drops what is too old, then the oldest beyond `max`
const trim = <V extends { at: number }>(map: Map<string, V>, oldest: number, max: number): void => {
    for (const [id, value] of map) {
        if (value.at >= oldest && map.size <= max) break;
        map.delete(id);
    }
};

export class LinkShelf {
    readonly #now: Clock;
    readonly #links = new Map<string, { link: ShelvedLink; at: number }>();
    readonly #forms = new Map<string, { id: string; at: number }>();

    constructor(now: Clock) {
        this.#now = now;
    }

    // Shelves a link; returns the id of the page that shows it. `once` is the
    // value of the form that made it, when it had one.
    put(link: ShelvedLink, once?: string): string {
        const at = this.#now();
        const id = randomToken();
        this.#links.set(id, { link, at });
        if (once !== undefined && once !== '') this.#forms.set(once, { id, at });
        this.#prune(at);
        return id;
    }

    // The link of a page, taken off the shelf: there is no second showing.
    take(id: string): ShelvedLink | undefined {
        this.#prune(this.#now());
        const found = this.#links.get(id);
        if (!found) return undefined;
        this.#links.delete(id);
        return found.link;
    }

    // The page of what a form already made, or undefined when it made nothing yet.
    madeBy(once: string): string | undefined {
        this.#prune(this.#now());
        return once === '' ? undefined : this.#forms.get(once)?.id;
    }

    get size(): number {
        return this.#links.size;
    }

    #prune(nowMs: number): void {
        trim(this.#links, nowMs - LINK_TTL_MS, MAX_LINKS);
        trim(this.#forms, nowMs - FORM_TTL_MS, MAX_FORMS);
    }
}
