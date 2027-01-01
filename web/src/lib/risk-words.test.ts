// Tests of the words for an accepted risk, whose end date is the same day for everybody.
import { afterEach, expect, test, vi } from 'vitest';
import { returnedInWords, riskInWords, riskWords, untilInWords } from './risk-words';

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

test('"Back since" has the day, the reason, and the Machines when only some are back', () => {
	vi.useFakeTimers({ now: new Date('2027-02-10T12:00:00Z') });
	const since = '2027-01-31';
	const back = (cause: Parameters<typeof returnedInWords>[0]['cause'], ...counts: number[]) =>
		returnedInWords({ since, cause }, ...counts);
	expect(back('time')).toBe('Back since 31 Jan: the accepted time ended.');
	expect(back('exploited')).toBe('Back since 31 Jan: the CVE is actively exploited now.');
	expect(back('severity', 5, 5)).toBe('Back since 31 Jan: its severity increased.');
	expect(back('person', 2, 5)).toBe(
		'Back since 31 Jan on 2 of 5 Machines: somebody ended the acceptance.'
	);
	expect(back('record_continued', 1, 5)).toBe(
		'Back since 31 Jan on 1 of 5 Machines: this Machine has a new Agent.'
	);
	expect(back('record_continued', 2, 5)).toBe(
		'Back since 31 Jan on 2 of 5 Machines: these Machines have a new Agent.'
	);
});

test('the form names each end, and not the exploited mark of a CVE that has it', () => {
	const { earlier } = riskWords.form;
	expect(earlier(false)).toBe(
		'It ends earlier if the Finding is Fixed or Closed, if the CVE becomes actively exploited, if its severity increases, if somebody ends it, or if the Machine gets a new Agent.'
	);
	expect(earlier(true)).toBe(
		'It ends earlier if the Finding is Fixed or Closed, if its severity increases, if somebody ends it, or if the Machine gets a new Agent.'
	);
	expect(riskWords.limitEntry(1)).toBe('At most 1 month');
});
