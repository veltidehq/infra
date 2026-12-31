// The words for what a report does not have, and why. A part of `text.ts`.
import type { components } from './api/generated/schema.js';

const number = new Intl.NumberFormat('en-GB');
/** "2,317", so that a large number is easy to read. */
export const countInWords = (count: number): string => number.format(count);

type Report = NonNullable<components['schemas']['Inventory']['report']>;
export type NotAssessedReason = Report['not_assessed'][number]['reason'];
export type MissingPart = Report['gaps'][number]['part'];
export type MissingReason = Report['gaps'][number]['reason'];

/** Also the reasons of a match, for packages that the Inventory itself would permit. */
export type AnyReason =
	NotAssessedReason | components['schemas']['Assessment']['not_assessed'][number]['reason'];

export const notAssessedInWords: Record<AnyReason, (count: number) => string> = {
	snap: (count) => (count === 1 ? '1 snap' : `${countInWords(count)} snaps`),
	other_source: (count) => `${countInWords(count)} from another repository`,
	unknown_source: (count) => `${countInWords(count)} from an unknown repository`,
	unsupported_system: (count) => `${countInWords(count)} on a system that Infra does not support`,
	no_data: (count) => `${countInWords(count)} without vulnerability data`,
	match_failed: (count) => `${countInWords(count)} that Infra could not match`
};
export const partsInWords: Record<MissingPart | 'onlyUpdates', string> = {
	next_kernel: 'Unknown',
	services: 'Infra does not know the services',
	packages: 'Infra does not know the packages',
	updates: 'Infra does not know the offered versions and the repositories',
	/** An `rpm` says itself where it comes from. */
	onlyUpdates: 'Infra does not know the offered versions and the excluded packages',
	snaps: 'Infra does not know the snaps',
	old_versions: 'Infra does not know which processes use an old version'
};
export const missingInWords: Record<MissingReason, string> = {
	failed: 'a program on this Machine failed',
	no_package_lists:
		'this Machine does not have all package lists, so run apt-get update or dnf makecache on it',
	no_systemd: 'this Machine runs without systemd',
	unsupported_system: 'the Agent cannot read them on this system',
	own_choice: 'somebody chose another entry of the boot menu',
	no_boot_menu: 'the Agent found no boot menu',
	other: 'a newer Agent gave a reason that this version of Infra does not know'
};
/** Why this part is missing. NOTE: an older Agent does not look for old versions, and then the Server has no other reason. */
export const missingPartInWords = (
	part: MissingPart | 'onlyUpdates',
	reason: MissingReason
): string => {
	const why =
		part === 'old_versions' && reason === 'other'
			? 'the Agent on this Machine is too old for it, or it gave a reason that this version of Infra does not know'
			: missingInWords[reason];
	return `${partsInWords[part]}: ${why}.`;
};
