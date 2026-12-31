// Tests of the words for the states of a Finding.
import { expect, test, vi } from 'vitest';
import type { Finding } from './api/client';
import { chipInWords, noteInWords, statesInWords } from './state-words';

const time = (day: number) => `2026-12-${day}T10:00:00.000000Z`;
const one = (state: Finding['state'], change: Partial<Finding> = {}) => ({
	state,
	since: time(24),
	came_back: false,
	confirmation: null,
	closed_by: null,
	...change
});
const waits = (
	since: number,
	stopped_by: 'not_reporting' | 'agent_revoked' | 'not_assessed' | null = null
) => ({
	confirmation: { waits_since: time(since), stopped_by }
});

test('each state has its words, and a fixed one says what it waits for', () => {
	vi.setSystemTime(time(28));
	for (const [finding, chip, note] of [
		[one('open'), 'Open since 24 Dec', undefined],
		[one('open', { came_back: true }), 'It came back on 24 Dec', undefined],
		[one('restart_needed'), 'Restart needed', undefined],
		[one('restart_needed', { came_back: true }), 'Restart needed', 'It came back on 24 Dec'],
		[one('fixed', waits(24)), 'Fixed on 24 Dec', 'Confirmed after 24 hours if it stays so'],
		[one('fixed', waits(26)), 'Fixed on 24 Dec', 'The 24 hours began again on 26 Dec'],
		[
			one('fixed', waits(26, 'not_reporting')),
			'Fixed on 24 Dec',
			'Not confirmed: web-02 stopped reporting'
		],
		[
			one('fixed', waits(24, 'agent_revoked')),
			'Fixed on 24 Dec',
			'Not confirmed: its Agent was revoked'
		],
		[one('confirmed'), 'Confirmed on 24 Dec', undefined],
		[
			one('fixed', waits(24, 'not_assessed')),
			'Fixed on 24 Dec',
			'Not confirmed: Infra does not assess the installed package'
		],
		[one('closed', { closed_by: 'machine_removed' }), 'Closed: Machine removed', undefined],
		[
			one('closed', { closed_by: 'new_data' }),
			'Closed on 24 Dec',
			'No longer applies: the Vulnerability Data changed'
		]
	] as const) {
		expect(chipInWords(finding)).toBe(chip);
		expect(noteInWords(finding, 'web-02'), chip).toBe(note);
	}
	vi.useRealTimers();
});

test('Machines in different states are counted in words', () => {
	const none = { open: 0, restart_needed: 0, fixed: 0, confirmed: 0, closed: 0 };
	expect(statesInWords({ ...none, open: 1, fixed: 19 })).toBe('Open on 1, Fixed on 19');
	expect(statesInWords({ ...none, restart_needed: 2, confirmed: 1200, closed: 1 })).toBe(
		'Restart needed on 2, Confirmed on 1,200, Closed on 1'
	);
	expect(statesInWords(none)).toBe('');
});
