// The numbers of the Findings for Home: the call and the check of its answer.
import { isListOf, isWordOf } from './checks.js';
import { type Answer, ask, client } from './client.js';
import { hasCounts, isVulnerabilityGroup, severities } from './finding-checks.js';
import type { components } from './generated/schema.js';

export type FindingSummary = components['schemas']['FindingSummary'];
export type VulnerabilityGroup = components['schemas']['VulnerabilityGroup'];

/** NOTE: a severity that is missing is no 0. */
const hasEachSeverity = (data: unknown) =>
	isListOf((one) => hasCounts(one, 'finding_count') && isWordOf(severities, one.severity), data) &&
	new Set((data as FindingSummary['severities']).map(({ severity }) => severity)).size ===
		Object.keys(severities).length;

export const isFindingSummary = (data: unknown): data is FindingSummary =>
	hasCounts(data, 'exploited_count', 'accepted_count') &&
	hasCounts(data.counts, 'vulnerabilities', 'findings', 'machines', 'need_attention') &&
	hasCounts(data.machines, 'all', 'not_assessed', 'waiting') &&
	hasEachSeverity(data.severities) &&
	isListOf(isVulnerabilityGroup, data.groups);

export function getFindingSummary(): Promise<Answer<FindingSummary>> {
	return ask((signal) => client.GET('/api/v1/findings/summary', { signal }), isFindingSummary);
}
