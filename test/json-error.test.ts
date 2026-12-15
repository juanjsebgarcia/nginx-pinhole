import { test } from 'node:test';
import assert from 'node:assert/strict';
import { jsonErrorOffset, jsonErrorPlace } from '../lib/json_error.ts';

// The scanner agrees with JSON.parse on what is valid JSON, and on where a
// broken document goes wrong whenever JSON.parse says where.
test('jsonErrorOffset: valid documents have none, broken ones the offset JSON.parse names', () => {
    const valid = [
        '{}',
        ' [ ] ',
        '{"a":[1,-2.5e3,true,false,null,"x\\u00e9\\n"],"b":{"c":"\\"\\\\\\/"}}',
        '0',
        '"text"',
        '\n{\r\n\t"a" : 1\n}\n',
    ];
    for (const text of valid) {
        assert.doesNotThrow(() => JSON.parse(text));
        assert.equal(jsonErrorOffset(text), undefined, text);
    }
    const broken = [
        '{"a":1,}',
        '{"a" 1}',
        '[1 2]',
        '{"a":01}',
        '{"a":"\u0001"}',
        '{"a":"\\q"}',
        '{"a":"\\u12G4"}',
        '{"a":1}}',
        '{a:1}',
        '[-]',
        '"open',
        '',
        '  ',
        '{"a":1.}',
    ];
    for (const text of broken) {
        assert.throws(() => JSON.parse(text));
        const offset = jsonErrorOffset(text);
        assert.equal(typeof offset, 'number', text);
        try {
            JSON.parse(text);
        } catch (e) {
            const position = /at position (\d+)/.exec((e as Error).message)?.[1];
            if (position !== undefined) assert.equal(offset, Number(position), text);
        }
    }
});

test('jsonErrorPlace: lines and columns count from 1', () => {
    assert.equal(jsonErrorPlace('{"a":1}'), undefined);
    assert.equal(jsonErrorPlace('x'), 'line 1, column 1');
    assert.equal(jsonErrorPlace('{\n  "a": 1,\n}'), 'line 3, column 1');
    assert.equal(jsonErrorPlace('{\r\n  "a" 1}'), 'line 2, column 7');
});
