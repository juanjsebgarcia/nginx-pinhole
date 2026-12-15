// Admin passwords that are long enough but still among the first a guesser
// tries. The admin pages slow guessing down (middleware/admin_auth.ts), but
// only a password that is not on a guesser's list keeps them out.

// Common passwords of 12 or more characters, in lower case, as they appear
// near the top of the published lists of leaked passwords, plus the names
// of this project and of the places it runs.
const COMMON = new Set([
    'password1234',
    'password12345',
    'password123456',
    'password1234!',
    'passwordpassword',
    'p@ssw0rd1234',
    'p@ssword1234',
    'passw0rd1234',
    'administrator',
    'administrator1',
    'adminadminadmin',
    'adminpassword',
    'admin1234567',
    'admin12345678',
    'admin123456789',
    'changeme1234',
    'letmein12345',
    'welcome12345',
    'iloveyou1234',
    'trustno1trustno1',
    'superman1234',
    'football1234',
    'baseball1234',
    'princess1234',
    'sunshine1234',
    'monkey123456',
    'dragon123456',
    'master123456',
    'qwerty123456',
    '123456qwerty',
    '1q2w3e4r5t6y',
    '1qaz2wsx3edc',
    'q1w2e3r4t5y6',
    'zaq12wsxcde3',
    'correcthorsebatterystaple',
    'correct horse battery staple',
    'correct-horse-battery-staple',
    'nginxpinhole',
    'nginx-pinhole',
    'nginx pinhole',
    'pinholeadmin',
    'pinhole-admin',
    'pinholepassword',
    'unraid123456',
    'unraidunraid',
    'jellyfin1234',
]);

// Runs along a keyboard row or the alphabet, forwards or backwards, from
// any point and as long as wanted: "abcdefghijkl", "123456789012", "qwertyuiopas".
const SEQUENCES = [
    'abcdefghijklmnopqrstuvwxyz',
    'zyxwvutsrqponmlkjihgfedcba',
    '1234567890',
    '0987654321',
    'qwertyuiopasdfghjklzxcvbnm',
    'mnbvcxzlkjhgfdsapoiuytrewq',
];

const isSequence = (text: string): boolean =>
    SEQUENCES.some((sequence) => sequence.repeat(Math.ceil(text.length / sequence.length) + 1).includes(text));

// Why `password` is too easy to guess, or undefined when it is not.
export const weakPasswordReason = (password: string): string | undefined => {
    const text = password.trim().toLowerCase();
    if (new Set(text).size < 5) return 'it is made of fewer than 5 different characters';
    if (COMMON.has(text)) return 'it is one of the commonest passwords';
    if (isSequence(text)) return 'it is a run of the alphabet, the digits or a keyboard row';
    return undefined;
};
