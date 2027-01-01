// The checks of the entries of the History. A word that this page does not know is no answer of this Infra.
import { hasTexts, isCount, isObject, isTextOrNull, isTime, isWordOf } from './checks.js';
import type { components } from './generated/schema.js';
import { isDay } from './risk-checks.js';

type HistoryEntry = components['schemas']['HistoryEntry'];
type HistoryPage = components['schemas']['HistoryPage'];

// Records, so that the types of the contract refuse a word that is missing here.
const actions: Record<HistoryEntry['action'], true> = {
	sign_in: true,
	sign_out: true,
	password_set: true,
	join_proof_created: true,
	join_proof_withdrawn: true,
	server_identity_created: true,
	machine_joined: true,
	agent_revoked: true,
	machine_removed: true,
	identity_conflict: true,
	record_continued: true,
	replacement_declined: true,
	risk_accepted: true,
	risk_ended: true,
	acceptance_limit_changed: true
};
const people: Record<HistoryEntry['person'], true> = {
	local_account: true,
	host_command: true,
	not_signed_in: true,
	infra: true,
	agent: true
};
const isAcceptedRisk = (data: unknown) =>
	hasTexts(data, 'vulnerability_id', 'reason') && isDay(data.until);
const isHistoryEntry = (data: unknown): data is HistoryEntry =>
	isObject(data) &&
	typeof data.id === 'string' &&
	isTime(data.occurred_at) &&
	isWordOf(actions, data.action) &&
	isWordOf(people, data.person) &&
	(data.result === 'done' || data.result === 'refused') &&
	isTextOrNull(data.refusal) &&
	typeof data.is_limit_reached === 'boolean' &&
	(data.result === 'done' && (data.action === 'risk_accepted' || data.action === 'risk_ended')
		? isAcceptedRisk(data.accepted_risk)
		: data.accepted_risk === null) &&
	(data.result === 'done' && data.action === 'acceptance_limit_changed'
		? isCount(data.longest_months)
		: data.longest_months === null);

export const isHistoryPage = (data: unknown): data is HistoryPage =>
	isObject(data) &&
	Array.isArray(data.history_entries) &&
	data.history_entries.every(isHistoryEntry) &&
	isTextOrNull(data.next_cursor);
