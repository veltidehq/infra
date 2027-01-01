// Tests of the words for an accepted risk, whose end date is the same day for everybody.
import { afterEach, expect, test, vi } from 'vitest';
import { riskInWords, riskWords, untilInWords } from './risk-words';

afterEach(() => vi.useRealTimers());

test('the end date is a day in UTC, with its year only when it is far away', () => {
	vi.useFakeTimers({ now: new Date('2026-12-31T23:30:00Z') });
	expect(untilInWords('2027-01-31')).toBe('31 Jan');
	expect(untilInWords('2027-10-27')).toBe('27 Oct');
	expect(untilInWords('2027-12-31')).toBe('31 Dec 2027');
	expect(riskWords.form.until('2027-12-31')).toContain('at most 31 December 2027');
	const risk = { person: 'local_account', reason: 'Payment freeze', until: '2027-01-31' } as const;
	expect(riskInWords(risk)).toBe('Local account, until 31 Jan: Payment freeze');
	expect(riskWords.entry('CVE-1', '2026-03-31', 'Freeze')).toBe(
		'CVE-1, until 31 March 2026: Freeze'
	);
});

test('the number of the accepted ones is always a sentence', () => {
	const { leftOut } = riskWords.list;
	expect([0, 1, 1400].map(leftOut)).toEqual([
		'This list leaves out no Accepted Findings.',
		'1 Accepted Finding is not in this list.',
		'1,400 Accepted Findings are not in this list.'
	]);
	expect(riskWords.list.numbers({ findings: 3, vulnerabilities: 2, machines: 1 })).toBe(
		'3 Accepted Findings: 2 vulnerabilities on 1 Machine.'
	);
	expect(riskWords.on(2, 3)).toBe('On 2 of 3 Machines');
	expect(riskWords.on(1, 1)).toBe('On 1 Machine');
});
