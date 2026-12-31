// A pretend report of a Machine, for the browser tests.
import type { components } from '#lib/api/generated/schema.js';

export type Report = NonNullable<components['schemas']['Inventory']['report']>;
type Package = components['schemas']['Package'];

export function installed(name: string, change: Partial<Package> = {}): Package {
	return {
		name,
		version: '1.0-1',
		architecture: 'amd64',
		source: name,
		module_stream: null,
		origins: ['Ubuntu'],
		is_held: false,
		offered_version: null,
		not_assessed: null,
		...change
	};
}

/** The report of a small Machine with Ubuntu. */
export function report(change: Partial<Report> = {}): Report {
	return {
		reported_at: '2026-03-10T09:10:00.123456Z',
		agent_version: '0.1.0',
		system: {
			id: 'ubuntu',
			version: '24.04',
			name: 'Ubuntu 24.04.3 LTS',
			architecture: 'x86_64',
			is_image_based: false
		},
		boot_id: '337a9d79-6201-46d3-a4f3-c66113d57a95',
		running_kernel: '6.8.0-88-generic',
		next_kernel: '6.8.0-90-generic',
		other_kernels: [],
		virtual_machines: 0,
		managed_node: null,
		repository_version: null,
		cannot_update: null,
		services: [
			{ name: 'cron.service', state: 'active', sub_state: 'running' },
			{ name: 'backup.service', state: 'failed', sub_state: 'failed' }
		],
		packages: [installed('bash')],
		snaps: [],
		old_versions: [],
		gaps: [],
		not_assessed: [],
		...change
	};
}
