// The checks of an accepted risk, in the answers about Findings and in the History.
import { hasTexts, isCount, isObject, isWordOf } from './checks.js';
import type { components } from './generated/schema.js';

type Schemas = components['schemas'];

const people: Record<NonNullable<Schemas['AcceptedRisk']>['person'], true> = {
	local_account: true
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

export const isRiskAcceptance = (data: unknown): data is Schemas['RiskAcceptance'] =>
	isObject(data) && isCount(data.machine_count);
