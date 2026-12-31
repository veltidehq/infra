// The checks of the saved changes of a vulnerability: the two states, the old and the new values, and the cause.
import { hasTexts, isListOf, isObject, isTextOrNull, isTime, isWordOf } from './checks.js';
import { severities, states } from './finding-checks.js';
import type { components } from './generated/schema.js';

type Schemas = components['schemas'];

const causes: Record<Schemas['VulnerabilityChange']['cause'], true> = {
	outside_infra: true,
	new_data: true,
	machine_removed: true
};
/** "Installed" is no other fix, because the state says it. */
const changedFixes: Record<NonNullable<Schemas['ChangedFix']>, true> = {
	available: true,
	held: true,
	not_in_sources: true,
	not_released: true,
	refused: true
};

/** The old and the new value of a change, or `null` for both. */
const isPair = (isValue: (data: unknown) => boolean, old: unknown, now: unknown) =>
	old === null ? now === null : isValue(old) && isValue(now);

const isStateOrNull = (data: unknown) => data === null || isWordOf(states, data);

export const isVulnerabilityChanges = (data: unknown): data is Schemas['VulnerabilityChanges'] =>
	isObject(data) &&
	isListOf(
		(one) =>
			hasTexts(one, 'id', 'machine_id', 'machine_name', 'source_package') &&
			typeof one.is_machine_removed === 'boolean' &&
			isStateOrNull(one.old_state) &&
			isStateOrNull(one.new_state) &&
			isPair((fix) => isWordOf(changedFixes, fix), one.old_fix, one.new_fix) &&
			isPair((word) => isWordOf(severities, word), one.old_severity, one.new_severity) &&
			isPair((is) => typeof is === 'boolean', one.old_is_exploited, one.new_is_exploited) &&
			isWordOf(causes, one.cause) &&
			(one.data_published_at === null || isTime(one.data_published_at)) &&
			isTime(one.changed_at),
		data.changes
	) &&
	isTextOrNull(data.next_cursor);
