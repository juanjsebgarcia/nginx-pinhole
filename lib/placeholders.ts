// Secrets that are not secret: the example values the project's own files
// show (pinhole.example.json, the README, docs/, docker-compose.yaml,
// .env.example), copied in as they are. Anyone who has read those files knows
// them, so Nginx Pinhole refuses to start with one (test/placeholders.test.ts
// checks that every example in those files is on this list or caught by the
// pattern below).

// Keys, passwords and secrets of the examples, exactly as shown.
const EXAMPLES = new Set(
    [
        // pinhole.example.json
        'replace-with-a-long-random-key-of-your-own',
        'one-long-random-key-per-person-works-best',
        'a-third-long-random-key-for-a-guest',
        'another-long-random-key-for-someone-else',
        // README.md
        'paste-a-long-random-key-here',
        // docs/configuration.md
        '9f2c7a1e5b8d4c3fa6e0d1b2c3d4e5f60718293a4b5c6d7e8f9012a3b4c5d6e7',
        '4a8e1c6f2b9d7e3a5c0f8b1d6e2a9c4f7b3e0d5a8c1f6b2e9d4a7c3f0b8e5d1a',
        'e7b5d3f1a9c8e6b4d2f0a8c6e4b2d0f9a7c5e3b1d9f7a5c3e1b9d7f5a3c1e8b6',
        '0b9d8f7a6c5e4b3d2f1a0c9e8b7d6f5a4c3e2b1d0f9a8c7e6b5d4f3a2c1e0b9d',
        // HEADER_SECRET
        '0f3a9c2b7d5e4a61',
        // the TOTP secret of the docs, a base32 example copied far and wide
        'JBSWY3DPEHPK3PXP',
        // docker-compose.yaml and docs/admin-panel.md
        'replace-with-a-long-password',
    ].map((value) => value.toLowerCase()),
);

// What the examples start a value with when it is a reminder to put one's own
// in its place.
const REMINDER = /^(?:replace|paste|change|your)[-_ ]|^changeme$|^replace-?me$/i;

// Whether a secret is one of the examples, or is still a reminder to replace it.
export const isPlaceholder = (value: string): boolean => {
    const text = value.trim();
    return EXAMPLES.has(text.toLowerCase()) || REMINDER.test(text);
};

// The same for an address that carries a secret in its path or query (an ntfy
// topic, a webhook token): "replace-me" anywhere in it.
export const hasPlaceholder = (url: string): boolean => /replace-?(?:me|with)/i.test(url);
