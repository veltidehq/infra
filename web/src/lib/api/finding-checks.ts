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
const states: Record<Schemas['Assessment']['state'], true> = {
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
const fixes: Record<Finding['fix'], true> = {
	available: true,
	held: true,
	not_in_sources: true,
	not_released: true,
	refused: true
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

export const isAssessment = (data: unknown): data is Schemas['Assessment'] =>
	isObject(data) &&
	isWordOf(states, data.state) &&
	typeof data.is_release_ended === 'boolean' &&
	isCountOrNull(data.finding_count) &&
	isCountOrNull(data.update_count) &&
	isListOf(
		(one) => isObject(one) && isWordOf(reasons, one.reason) && isCount(one.count),
		data.not_assessed
	);

const isInstalled = (data: unknown) => hasTexts(data, 'name', 'version', 'architecture');

const isFinding = (data: unknown) =>
	hasTexts(data, 'id') &&
	isWordOf(severities, data.severity) &&
	(data.score === null || typeof data.score === 'number') &&
	typeof data.is_exploited === 'boolean' &&
	isWordOf(fixes, data.fix) &&
	data.state === 'open' &&
	isTime(data.open_since) &&
	isListOf(isInstalled, data.packages);

const isOfPackage = (data: unknown) => {
	if (!hasTexts(data, 'source_package') || !isObject(data.fixes)) return false;
	const { fixes: counts } = data as { fixes: Record<string, unknown> };
	return (
		isCount(data.count) &&
		Object.keys(fixes).every((fix) => isCount(counts[fix])) &&
		isListOf(isInstalled, data.packages) &&
		isListOrNull(isFinding, data.findings)
	);
};

export const isMachineFindings = (data: unknown): data is Schemas['MachineFindings'] =>
	isObject(data) &&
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
