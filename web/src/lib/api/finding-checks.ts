// The checks of the answers about Findings and updates. A word that this page does not know is no answer of this Infra.
import {
	hasTexts,
	isCount,
	isListOf,
	isListOrNull,
	isObject,
	isTextOrNull,
	isTime,
	isWordOf
} from './checks.js';
import type { components } from './generated/schema.js';

type Schemas = components['schemas'];
type Finding = Schemas['Finding'];

// Records, so that the types of the contract refuse a word that is missing here.
const assessments: Record<Schemas['Assessment']['state'], true> = {
	waiting: true,
	assessed: true,
	no_data: true,
	no_packages: true
};
const reasons: Record<Schemas['Assessment']['not_assessed'][number]['reason'], true> = {
	no_data: true,
	match_failed: true
};
const severities: Record<Finding['severity'], true> = {
	critical: true,
	high: true,
	medium: true,
	low: true,
	negligible: true,
	unknown: true
};
const groups: Record<Schemas['FindingGroup'], true> = { exploited: true, ...severities };
const states: Record<Finding['state'], true> = {
	open: true,
	restart_needed: true,
	fixed: true,
	confirmed: true,
	closed: true
};
type Confirmation = NonNullable<Finding['confirmation']>;
const stops: Record<NonNullable<Confirmation['stopped_by']>, true> = {
	not_reporting: true,
	agent_revoked: true,
	identity_conflict: true,
	not_assessed: true
};
const closers: Record<NonNullable<Schemas['ClosedBy']>, true> = {
	new_data: true,
	machine_removed: true
};
const needs: Record<Schemas['RestartNeeds'], true> = {
	service_restart: true,
	no_safe_restart: true,
	reboot: true,
	unknown: true
};
const fixes: Record<NonNullable<Finding['fix']>, true> = {
	installed: true,
	available: true,
	held: true,
	not_in_sources: true,
	not_released: true,
	refused: true
};
/** "Installed" is no other fix, because the state says it. */
const changedFixes: Record<NonNullable<Schemas['ChangedFix']>, true> = {
	available: true,
	held: true,
	not_in_sources: true,
	not_released: true,
	refused: true
};
const vendors: Record<Schemas['VulnerabilityDetail']['vendors'][number]['vendor'], true> = {
	ubuntu: true,
	debian: true,
	red_hat: true,
	oracle: true,
	amazon: true
};
const sources: Record<
	NonNullable<Schemas['VulnerabilityDescription']['description']>['source'],
	true
> = { nvd: true, ...vendors };
const causes: Record<Schemas['VulnerabilityChange']['cause'], true> = {
	outside_infra: true,
	new_data: true,
	machine_removed: true
};
const missing: Record<NonNullable<Schemas['MachineUpdates']['missing']>, true> = {
	failed: true,
	no_package_lists: true,
	no_systemd: true,
	unsupported_system: true,
	own_choice: true,
	no_boot_menu: true,
	other: true
};

/** A number, or `null` when nobody knows it. A missing one is neither. */
const isCountOrNull = (data: unknown) => data === null || isCount(data);

const isText = (data: unknown) => typeof data === 'string';

export const isRestart = (data: unknown): data is Schemas['Restart'] =>
	isObject(data) &&
	isWordOf(needs, data.needs) &&
	isListOf(isText, data.services) &&
	isListOf(isText, data.others) &&
	typeof data.is_old_kernel === 'boolean';

export const isAssessment = (data: unknown): data is Schemas['Assessment'] =>
	isObject(data) &&
	isWordOf(assessments, data.state) &&
	typeof data.is_release_ended === 'boolean' &&
	isCountOrNull(data.finding_count) &&
	isCountOrNull(data.update_count) &&
	isListOf(
		(one) => isObject(one) && isWordOf(reasons, one.reason) && isCount(one.count),
		data.not_assessed
	) &&
	isTextOrNull(data.system) &&
	isTextOrNull(data.release) &&
	(data.restart === null || isRestart(data.restart));

const isInstalled = (data: unknown) => hasTexts(data, 'name', 'version', 'architecture');

const isScoreOrNull = (data: unknown) => data === null || typeof data === 'number';

const isConfirmation = (data: unknown) =>
	isObject(data) &&
	isTime(data.waits_since) &&
	(data.stopped_by === null || isWordOf(stops, data.stopped_by));

/** A state with what belongs to it: a restart, a wait, the reason of its end or no fix any more, each one only for the states that have it. */
const hasState = (data: Record<string, unknown>) =>
	isWordOf(states, data.state) &&
	isTime(data.since) &&
	typeof data.came_back === 'boolean' &&
	(data.state === 'restart_needed' ? isRestart(data.restart) : data.restart === null) &&
	(data.state === 'fixed' ? isConfirmation(data.confirmation) : data.confirmation === null) &&
	(data.state === 'closed' ? isWordOf(closers, data.closed_by) : data.closed_by === null) &&
	(data.state === 'open' || data.state === 'restart_needed'
		? isWordOf(fixes, data.fix)
		: data.fix === null) &&
	(data.fix === 'installed') === (data.state === 'restart_needed') &&
	isListOf(isInstalled, data.removed_packages) &&
	isListOf(isText, data.old_versions);

const isFinding = (data: unknown) =>
	hasTexts(data, 'id') &&
	isWordOf(severities, data.severity) &&
	isScoreOrNull(data.score) &&
	typeof data.is_exploited === 'boolean' &&
	hasState(data) &&
	isListOf(isInstalled, data.packages);

const isFixes = (data: unknown) =>
	isObject(data) && Object.keys(fixes).every((fix) => isCount(data[fix]));

const isOfPackage = (data: unknown) =>
	hasTexts(data, 'source_package') &&
	isCount(data.count) &&
	isFixes(data.fixes) &&
	isListOf(isInstalled, data.packages) &&
	isListOrNull(isFinding, data.findings);

export const isMachineFindings = (data: unknown): data is Schemas['MachineFindings'] =>
	hasCounts(data, 'fixed_count', 'confirmed_count', 'closed_count') &&
	isListOf(
		(one) =>
			isObject(one) &&
			isWordOf(groups, one.group) &&
			isCount(one.count) &&
			isListOf(isOfPackage, one.packages),
		data.groups
	);

export const isFindingPage = (data: unknown): data is Schemas['FindingPage'] =>
	isObject(data) && isListOf(isFinding, data.findings) && isTextOrNull(data.next_cursor);

const isUpdate = (data: unknown) =>
	hasTexts(data, 'name', 'architecture', 'offered_version') &&
	isListOf((version) => typeof version === 'string', data.installed_versions) &&
	typeof data.is_held === 'boolean' &&
	typeof data.is_assessed === 'boolean' &&
	isCount(data.finding_count) &&
	isListOrNull(isFinding, data.findings);

export const isMachineUpdates = (data: unknown): data is Schemas['MachineUpdates'] =>
	isObject(data) &&
	isListOrNull(isUpdate, data.updates) &&
	(data.missing === null || isWordOf(missing, data.missing)) &&
	(data.lists_from === null || isTime(data.lists_from)) &&
	typeof data.are_lists_old === 'boolean';

const hasCounts = (data: unknown, ...names: string[]): data is Record<string, unknown> =>
	isObject(data) && names.every((name) => isCount(data[name]));

/** What both lists of the page Findings have. */
const isList = (data: unknown): data is Record<string, unknown> =>
	hasCounts(data, 'page', 'page_count', 'row_count', 'first_row') &&
	hasCounts(data.counts, 'vulnerabilities', 'findings', 'machines', 'need_attention') &&
	hasCounts(data.machines, 'all', 'not_assessed', 'waiting') &&
	isListOf(
		(one) => hasTexts(one, 'id', 'system', 'release') && isCount(one.machine_count),
		data.systems
	);

const isVulnerability = (data: unknown): data is Record<string, unknown> =>
	hasTexts(data, 'id') &&
	isWordOf(severities, data.severity) &&
	isScoreOrNull(data.score) &&
	typeof data.is_exploited === 'boolean' &&
	isListOf((name) => typeof name === 'string', data.source_packages) &&
	isCount(data.machine_count) &&
	isFixes(data.fixes);

const isMany = (data: unknown) => hasCounts(data, 'count', 'machine_count') && isFixes(data.fixes);

const isRow = (data: unknown) =>
	hasTexts(data, 'source_package') &&
	(data.many === null
		? isVulnerability(data.vulnerability)
		: data.vulnerability === null && isMany(data.many));

export const isFindingsByVulnerability = (
	data: unknown
): data is Schemas['FindingsByVulnerability'] =>
	isList(data) &&
	isListOf(
		(one) =>
			hasCounts(one, 'count', 'more') && isWordOf(groups, one.group) && isListOf(isRow, one.rows),
		data.groups
	);

export const isFindingsByMachine = (data: unknown): data is Schemas['FindingsByMachine'] =>
	isList(data) &&
	isListOf(
		(one) =>
			hasTexts(one, 'id', 'name') &&
			isTextOrNull(one.system) &&
			isTextOrNull(one.release) &&
			typeof one.is_removed === 'boolean' &&
			hasCounts(one, 'finding_count', 'attention_count'),
		data.rows
	);

export const isVulnerabilityDetail = (data: unknown): data is Schemas['VulnerabilityDetail'] =>
	isVulnerability(data) &&
	hasCounts(data.states, ...Object.keys(states)) &&
	isListOf(
		(one) =>
			isObject(one) &&
			isWordOf(vendors, one.vendor) &&
			isWordOf(severities, one.severity) &&
			isScoreOrNull(one.score) &&
			isCount(one.machine_count),
		data.vendors
	);

export const isVulnerabilityDescription = (
	data: unknown
): data is Schemas['VulnerabilityDescription'] =>
	isObject(data) &&
	(data.description === null ||
		(hasTexts(data.description, 'text') &&
			isWordOf(sources, data.description.source) &&
			typeof data.description.is_shortened === 'boolean'));

export const isVulnerabilityMachines = (data: unknown): data is Schemas['VulnerabilityMachines'] =>
	isObject(data) &&
	isListOf(
		(one) =>
			hasTexts(one, 'id', 'name') &&
			isTextOrNull(one.system) &&
			isTextOrNull(one.release) &&
			typeof one.is_removed === 'boolean' &&
			hasState(one) &&
			isListOf(isInstalled, one.installed) &&
			isListOrNull(isText, one.offered_versions),
		data.machines
	);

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
