// Tests of the form "Accept the risk": which days are possible, and which answer it asks for first.
import { expect, test } from 'vitest';
import { type Answers, firstDay, firstProblem } from './answers';

const NOW = Date.parse('2026-12-31T23:59:00Z');
/** What the Server says for 12 months. */
const LAST = '2027-12-31';
const good: Answers = { where: 'some', chosen: ['a'], until: '2027-01-31', reason: 'Freeze' };

test('the first day is tomorrow in UTC', () => {
	expect(firstDay(NOW)).toBe('2027-01-01');
	expect(firstDay(Date.parse('2028-02-28T00:00:00Z'))).toBe('2028-02-29');
});

test('the first answer that is missing or wrong stops the button', () => {
	expect(firstProblem(good, NOW, LAST)).toBeUndefined();
	expect(firstProblem({ ...good, where: 'all', chosen: [] }, NOW, LAST)).toBeUndefined();
	const empty: Answers = { where: undefined, chosen: [], until: '', reason: '' };
	expect(firstProblem(empty, NOW, LAST)?.field).toBe('where');
	for (const [change, field] of [
		[{ chosen: [], until: '' }, 'machines'],
		[{ until: '', reason: '' }, 'until'],
		[{ until: '2026-12-31' }, 'until'],
		[{ until: '2028-01-01' }, 'until'],
		[{ reason: ' \n' }, 'reason'],
		[{ reason: '😀'.repeat(1001) }, 'reason']
	] as const)
		expect(firstProblem({ ...good, ...change } as Answers, NOW, LAST)?.field).toBe(field);
	// The Server counts signs, and not the spaces around them.
	for (const change of [
		{ reason: ` ${'😀'.repeat(1000)} ` },
		{ until: '2027-01-01' },
		{ until: '2027-12-31' }
	])
		expect(firstProblem({ ...good, ...change }, NOW, LAST)).toBeUndefined();
	// Another limit, which Infra got while the form was open.
	expect(firstProblem(good, NOW, '2027-01-30')?.words).toContain('to 30 January 2027');
});
