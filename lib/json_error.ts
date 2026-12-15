// Where a JSON document first goes wrong, as a line and a column, without
// quoting any of it. JSON.parse's own message quotes the text around the
// mistake, which in a config file can be the end of an access key.

// The offset of the first character that is not valid JSON (the length of
// the text when it ends too early), or undefined when it is valid JSON.
export const jsonErrorOffset = (text: string): number | undefined => {
    let at = 0;
    const fail = (): never => {
        // eslint-disable-next-line @typescript-eslint/only-throw-error -- the offset is the result
        throw at;
    };
    const space = () => {
        while (at < text.length && ' \t\n\r'.includes(text.charAt(at))) at++;
    };
    const literal = (word: string) => {
        for (const character of word) {
            if (text.charAt(at) !== character) fail();
            at++;
        }
    };
    const string = () => {
        at++; // the opening quote
        for (;;) {
            if (at >= text.length) fail();
            const character = text.charAt(at);
            if (character === '"') {
                at++;
                return;
            }
            if (character < ' ') fail();
            if (character === '\\') {
                at++;
                const escaped = text.charAt(at);
                if ('"\\/bfnrt'.includes(escaped) && escaped !== '') {
                    at++;
                } else if (escaped === 'u') {
                    at++;
                    for (let i = 0; i < 4; i++) {
                        if (!/[0-9a-fA-F]/.test(text.charAt(at))) fail();
                        at++;
                    }
                } else {
                    fail();
                }
                continue;
            }
            at++;
        }
    };
    const digit = (): boolean => /[0-9]/.test(text.charAt(at));
    const digits = () => {
        if (!digit()) fail();
        while (digit()) at++;
    };
    const number = () => {
        if (text.charAt(at) === '-') at++;
        if (text.charAt(at) === '0') at++;
        else digits();
        if (text.charAt(at) === '.') {
            at++;
            digits();
        }
        if (text.charAt(at) === 'e' || text.charAt(at) === 'E') {
            at++;
            if (text.charAt(at) === '+' || text.charAt(at) === '-') at++;
            digits();
        }
    };
    const value = (): void => {
        space();
        const character = text.charAt(at);
        if (character === '{') {
            at++;
            space();
            if (text.charAt(at) === '}') {
                at++;
                return;
            }
            for (;;) {
                space();
                if (text.charAt(at) !== '"') fail();
                string();
                space();
                if (text.charAt(at) !== ':') fail();
                at++;
                value();
                space();
                if (text.charAt(at) === ',') {
                    at++;
                    continue;
                }
                if (text.charAt(at) === '}') {
                    at++;
                    return;
                }
                fail();
            }
        }
        if (character === '[') {
            at++;
            space();
            if (text.charAt(at) === ']') {
                at++;
                return;
            }
            for (;;) {
                value();
                space();
                if (text.charAt(at) === ',') {
                    at++;
                    continue;
                }
                if (text.charAt(at) === ']') {
                    at++;
                    return;
                }
                fail();
            }
        }
        if (character === '"') {
            string();
            return;
        }
        if (character === 't') {
            literal('true');
            return;
        }
        if (character === 'f') {
            literal('false');
            return;
        }
        if (character === 'n') {
            literal('null');
            return;
        }
        number();
    };
    try {
        value();
        space();
        return at < text.length ? at : undefined;
    } catch (e) {
        if (typeof e === 'number') return e;
        // nested too deeply to follow: no place can be given
        return undefined;
    }
};

// "line 3, column 14" for the first mistake in `text`, or undefined when
// none can be placed. Columns count UTF-16 code units, as editors mostly do.
export const jsonErrorPlace = (text: string): string | undefined => {
    const offset = jsonErrorOffset(text);
    if (offset === undefined) return undefined;
    const before = text.slice(0, offset);
    const line = before.split('\n').length;
    const column = offset - (before.lastIndexOf('\n') + 1) + 1;
    return `line ${line}, column ${column}`;
};
