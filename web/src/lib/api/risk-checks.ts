// The checks of an accepted risk, in the answers about Findings and in the History.
import { hasTexts, isCount, isObject, isWordOf } from './checks.js';
import type { components } from './generated/schema.js';

type Schemas = components['schemas'];

const people: Record<NonNullable<Schemas['AcceptedRisk']>['person'], true> = {
	local_account: true
};

const causes: Record<NonNullable<Schemas['ReturnedRisk']>['cause'], true> = {
	exploited: true,
	severity: true,
	person: true,
	record_continued: true,
	time: true
};

/** A day without a time, for example `2027-01-31`. */
export function isDay(data: unknown): boolean {
	if (typeof data !== 'string' || !/^\d{4}-\d\d-\d\d$/.test(data)) return false;
	const time = Date.parse(`${data}T00:00:00Z`);
	// A browser reads 31 February as a day in March.
	return !Number.isNaN(time) && new Date(time).toISOString().startsWith(data);
}

/** NOTE: a missing one is no `null`. Else a wrong answer would say that nobody accepted the risk. */
export const isRiskOrNull = (data: unknown): data is Schemas['AcceptedRisk'] =>
	data === null || (hasTexts(data, 'reason') && isWordOf(people, data.person) && isDay(data.until));

/** NOTE: as above, a missing one is no `null`. */
export const isReturnedOrNull = (data: unknown): data is Schemas['ReturnedRisk'] =>
	data === null || (isObject(data) && isDay(data.since) && isWordOf(causes, data.cause));

/** A decision that somebody can end. */
export const isAcceptance = (data: unknown): data is Schemas['Acceptance'] =>
	hasTexts(data, 'id') && isCount(data.machine_count) && isRiskOrNull(data);

export const isRiskSettings = (data: unknown): data is Schemas['AcceptedRiskSettings'] =>
	isObject(data) && isCount(data.longest_months) && isDay(data.last_day);

export const isRiskAcceptance = (data: unknown): data is Schemas['RiskAcceptance'] =>
	isObject(data) && isCount(data.machine_count);
