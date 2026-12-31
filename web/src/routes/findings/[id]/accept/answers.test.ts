// Tests of the form "Accept the risk": which days are possible, and which answer it asks for first.
import { expect, test } from 'vitest';
import { type Answers, daysFrom, firstProblem } from './answers';

const NOW = Date.parse('2026-12-31T23:59:00Z');
const good: Answers = { where: 'some', chosen: ['a'], until: '2027-01-31', reason: 'Freeze' };

test('the days go from tomorrow to the same day of the next year, in UTC', () => {
	expect(daysFrom(NOW)).toEqual({ first: '2027-01-01', last: '2027-12-31' });
	const leapDay = Date.parse('2028-02-29T12:00:00Z');
	expect(daysFrom(leapDay)).toEqual({ first: '2028-03-01', last: '2029-02-28' });
	expect(daysFrom(Date.parse('2027-02-28T00:00:00Z')).last).toBe('2028-02-28');
});

test('the first answer that is missing or wrong stops the button', () => {
	expect(firstProblem(good, NOW)).toBeUndefined();
	expect(firstProblem({ ...good, where: 'all', chosen: [] }, NOW)).toBeUndefined();
	const empty: Answers = { where: undefined, chosen: [], until: '', reason: '' };
	expect(firstProblem(empty, NOW)?.field).toBe('where');
	for (const [change, field] of [
		[{ chosen: [], until: '' }, 'machines'],
		[{ until: '', reason: '' }, 'until'],
		[{ until: '2026-12-31' }, 'until'],
		[{ until: '2028-01-01' }, 'until'],
		[{ reason: ' \n' }, 'reason'],
		[{ reason: '😀'.repeat(1001) }, 'reason']
	] as const)
		expect(firstProblem({ ...good, ...change } as Answers, NOW)?.field).toBe(field);
	// The Server counts signs, and not the spaces around them.
	for (const change of [
		{ reason: ` ${'😀'.repeat(1000)} ` },
		{ until: '2027-01-01' },
		{ until: '2027-12-31' }
	])
		expect(firstProblem({ ...good, ...change }, NOW)).toBeUndefined();
});
