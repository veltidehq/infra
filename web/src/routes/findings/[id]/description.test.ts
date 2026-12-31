// Tests of the start of a long description.
import { expect, test } from 'vitest';
import { startOf } from './description';

test('only a long text has a start of its own, which ends after a word', () => {
	expect(startOf('word '.repeat(140))).toBeUndefined();
	const start = startOf('word '.repeat(141));
	expect(start).toBe(`${'word '.repeat(120).trim()}…`);
});

test('a text without a space ends after a whole sign', () => {
	const start = startOf('🐧'.repeat(1000));
	expect(start).toBe(`${'🐧'.repeat(600)}…`);
});
