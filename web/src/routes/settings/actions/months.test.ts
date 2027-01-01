// Tests of the field for the longest time: only what the Server takes.
import { expect, test } from 'vitest';
import { readMonths } from './months';

test('only a whole number from 1 to 24 is a number of months', () => {
	expect(['1', '12', ' 24 ', '03'].map(readMonths)).toEqual([1, 12, 24, 3]);
	for (const wrong of [
		'',
		' ',
		'0',
		'25',
		'100',
		'1.5',
		'1,5',
		'-3',
		'+3',
		'3e0',
		'three',
		'3 months'
	])
		expect(readMonths(wrong), wrong).toBeUndefined();
});
