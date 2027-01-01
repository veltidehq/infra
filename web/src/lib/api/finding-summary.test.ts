// Tests that only a whole answer about Home is taken.
import { expect, test } from 'vitest';
import { isFindingSummary } from './finding-summary';

const words = ['critical', 'high', 'medium', 'low', 'negligible', 'unknown'];
const summary = {
	counts: { vulnerabilities: 2, findings: 3, machines: 2, need_attention: 0 },
	exploited_count: 0,
	severities: words.map((severity) => ({ severity, finding_count: 0 })),
	accepted_count: 0,
	machines: { all: 2, not_assessed: 0, waiting: 0 },
	groups: [] as object[]
};

test('a whole answer is taken', () => {
	expect(isFindingSummary(summary)).toBe(true);
});

test('a missing or wrong part is refused, because it is no 0', () => {
	for (const change of [
		{ counts: { ...summary.counts, need_attention: undefined } },
		{ exploited_count: null },
		{ accepted_count: undefined },
		{ machines: undefined },
		{ severities: summary.severities.slice(1) },
		{ severities: [...summary.severities.slice(1), summary.severities[1]] },
		{ severities: words.map((severity) => ({ severity })) },
		{ severities: undefined },
		{ groups: [{ group: 'later', count: 1, more: 0, rows: [] }] },
		{ groups: undefined }
	])
		expect(isFindingSummary({ ...summary, ...change }), JSON.stringify(change)).toBe(false);
});
