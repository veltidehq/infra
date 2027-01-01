// Tests of the words of Home that depend on a number or on the state of a Machine.
import { expect, test } from 'vitest';
import { homeWords } from './home-words';

test('the strip says for each silent Machine since when or why', () => {
	const one = { name: 'edge-07', revoked_at: null, seconds_since_report: 5 * 3600 };
	const said = homeWords.strip.silentOne;
	expect(said(one)).toBe('edge-07 silent for 5 h');
	expect(said({ ...one, seconds_since_report: null })).toBe('edge-07: no report since it joined');
	expect(said({ ...one, revoked_at: '2026-03-10T09:12:00Z' })).toBe(
		'edge-07: Agent revoked on 10 March 2026'
	);
});

test('one of a thing has its own words', () => {
	const { strip, attention, findings } = homeWords;
	expect(strip.data(9 * 3600)).toBe('Vulnerability Data 9 h old');
	expect(strip.data(9 * 24 * 3600)).toBe('Vulnerability Data 9 days old');
	expect(strip.report(47, 48)).toBe('47 of 48 Machines report');
	expect(strip.report(1, 48)).toBe('1 of 48 Machines reports');
	expect(strip.report(0, 1)).toBe('0 of 1 Machine reports');
	expect(attention.review(1)).toBe('Review 1 vulnerability');
	expect(attention.review(3)).toBe('Review all 3 vulnerabilities');
	expect(findings.accepted(1).join('')).toBe('1 Accepted Finding is not in these numbers.');
	expect(findings.accepted(2).join('')).toBe('2 Accepted Findings are not in these numbers.');
});
