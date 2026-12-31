// The checks of an accepted risk, in the answers about Findings and in the History.
import { hasTexts, isCount, isObject, isWordOf } from './checks.js';
import type { components } from './generated/schema.js';

type Schemas = components['schemas'];

const people: Record<NonNullable<Schemas['AcceptedRisk']>['person'], true> = {
	local_account: true
};

/** A day without a time, for example `2027-01-31`. */
export const isDay = (data: unknown) =>
	typeof data === 'string' &&
	/^\d{4}-\d\d-\d\d$/.test(data) &&
	!Number.isNaN(Date.parse(`${data}T00:00:00Z`));

/** NOTE: a missing one is no `null`. Else a wrong answer would say that nobody accepted the risk. */
export const isRiskOrNull = (data: unknown): data is Schemas['AcceptedRisk'] =>
	data === null || (hasTexts(data, 'reason') && isWordOf(people, data.person) && isDay(data.until));

export const isRiskAcceptance = (data: unknown): data is Schemas['RiskAcceptance'] =>
	isObject(data) && isCount(data.machine_count);
