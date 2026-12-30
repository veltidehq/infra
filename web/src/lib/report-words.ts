// The words for what a report does not have, and why. A part of `text.ts`.
import type { components } from './api/generated/schema.js';

type Report = NonNullable<components['schemas']['Inventory']['report']>;
export type NotAssessedReason = Report['not_assessed'][number]['reason'];
export type MissingPart = Report['gaps'][number]['part'];
export type MissingReason = Report['gaps'][number]['reason'];

export const notAssessedInWords: Record<NotAssessedReason, (count: number) => string> = {
	snap: (count) => (count === 1 ? '1 snap' : `${count} snaps`),
	other_source: (count) => `${count} from another repository`,
	unknown_source: (count) => `${count} from an unknown repository`,
	unsupported_system: (count) => `${count} on a system that Infra does not support`
};
export const partsInWords: Record<MissingPart | 'onlyUpdates', string> = {
	next_kernel: 'Unknown',
	services: 'Infra does not know the services',
	packages: 'Infra does not know the packages',
	updates: 'Infra does not know the offered versions and the repositories',
	/** An `rpm` says itself where it comes from. */
	onlyUpdates: 'Infra does not know the offered versions and the excluded packages',
	snaps: 'Infra does not know the snaps'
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
