// Test that the page takes only an answer with entries, proofs, Machines, an Inventory or Vulnerability Data that it can show.
import { afterAll, expect, test, vi } from 'vitest';

let page: unknown;
// The client keeps the `fetch` and the `Request` of its creation, and Node refuses an address without a host.
vi.stubGlobal('fetch', async () => Response.json(page));
vi.stubGlobal(
	'Request',
	class extends Request {
		constructor(address: string, init?: RequestInit) {
			super(new URL(address, 'https://infra.test'), init);
		}
	}
);
const {
	createJoinProof,
	getHistoryPage,
	getInventory,
	getJoinProofs,
	getMachines,
	getVulnerabilityData
} = await import('./client');
afterAll(() => vi.unstubAllGlobals());

const entry = {
	id: '019b5000-0000-7000-8000-202603100912',
	occurred_at: '2026-03-10T09:12:00.000000Z',
	action: 'sign_in',
	person: 'local_account',
	result: 'done',
	refusal: null,
	is_limit_reached: false,
	accepted_risk: null,
	longest_months: null
};
const accepted_risk = {
	vulnerability_id: 'CVE-1',
	reason: '<b>Freeze</b>',
	until: '2027-01-31'
};
const pageWith = (change: object) => ({
	history_entries: [entry, { ...entry, ...change }],
	next_cursor: null
});

test.each([
	['a change', pageWith({})],
	['a refusal', pageWith({ result: 'refused', refusal: 'a_later_code', is_limit_reached: true })],
	['an accepted risk', pageWith({ action: 'risk_accepted', accepted_risk })],
	['the end of one', pageWith({ action: 'risk_ended', accepted_risk })],
	['a new limit', pageWith({ action: 'acceptance_limit_changed', longest_months: 3 })],
	['a cursor', { ...pageWith({}), next_cursor: entry.id }],
	['no entry', { history_entries: [], next_cursor: null }]
])('the page takes %s', async (_, answer) => {
	page = answer;
	expect(await getHistoryPage(null)).toEqual({ data: answer });
});

test.each([
	['id', pageWith({ id: 1 })],
	['occurred_at', pageWith({ occurred_at: 'no time' })],
	['occurred_at that is no text', pageWith({ occurred_at: 1773133920000 })],
	['action', pageWith({ action: 'later' })],
	['person', pageWith({ person: 'later' })],
	['result', pageWith({ result: 'later' })],
	['refusal', pageWith({ refusal: undefined })],
	['is_limit_reached', pageWith({ is_limit_reached: 'false' })],
	['accepted_risk that is absent', pageWith({ accepted_risk: undefined })],
	['accepted_risk without its action', pageWith({ accepted_risk })],
	['action without its accepted_risk', pageWith({ action: 'risk_accepted' })],
	['end without its accepted_risk', pageWith({ action: 'risk_ended' })],
	['limit without its number', pageWith({ action: 'acceptance_limit_changed' })],
	['number without its limit', pageWith({ longest_months: 3 })],
	['longest_months that is absent', pageWith({ longest_months: undefined })],
	[
		'end of an accepted risk',
		pageWith({
			action: 'risk_accepted',
			accepted_risk: { ...accepted_risk, until: '2027-01-31T00:00Z' }
		})
	],
	['next_cursor', { ...pageWith({}), next_cursor: 25 }],
	['history_entries', { history_entries: entry, next_cursor: null }]
])('the page refuses an answer with a wrong %s', async (_, answer) => {
	page = answer;
	expect(await getHistoryPage(null)).toBeUndefined();
});

const proof = {
	id: '019b5000-0000-7000-8000-202603100912',
	kind: 'agent',
	created_at: '2026-03-10T09:12:00.000000Z',
	expires_at: '2026-03-17T09:12:00.000000Z',
	withdrawn_at: null,
	is_valid: true,
	machine_count: 0
};
const token = 'infra-agent.a.b';
const agent_address = 'infra.example:8443';

test('the page takes a list of proofs, and a new proof', async () => {
	page = { join_proofs: [proof, { ...proof, withdrawn_at: proof.created_at, is_valid: false }] };
	expect(await getJoinProofs()).toEqual({ data: page });
	page = { join_proof: proof, token, agent_address };
	expect(await createJoinProof(proof.expires_at)).toEqual({ data: page });
});

test.each([
	['id', { id: 1 }],
	['kind', { kind: 'reader' }],
	['created_at', { created_at: 'no time' }],
	['expires_at', { expires_at: null }],
	['withdrawn_at', { withdrawn_at: 'no time' }],
	['withdrawn_at that is absent', { withdrawn_at: undefined }],
	['is_valid', { is_valid: 'true' }],
	['machine_count', { machine_count: '3' }]
])('the page refuses a proof with a wrong %s', async (_, change) => {
	page = { join_proofs: [proof, { ...proof, ...change }] };
	expect(await getJoinProofs()).toBeUndefined();
	page = { join_proof: { ...proof, ...change }, token, agent_address };
	expect(await createJoinProof(proof.expires_at)).toBeUndefined();
});

test('the page refuses a list that is no list, and a new proof without itself or its address', async () => {
	page = { join_proofs: proof };
	expect(await getJoinProofs()).toBeUndefined();
	page = { join_proof: proof, agent_address };
	expect(await createJoinProof(proof.expires_at)).toBeUndefined();
	page = { join_proof: proof, token };
	expect(await createJoinProof(proof.expires_at)).toBeUndefined();
});

const machine = {
	id: proof.id,
	name: 'web-01',
	joined_at: '2026-03-10T09:12:00.000000Z',
	last_reported_at: null,
	seconds_since_report: null,
	is_reporting: true,
	revoked_at: null,
	conflict_since: null,
	possible_replacement_of: null,
	assessment: {
		state: 'waiting',
		is_release_ended: false,
		finding_count: null,
		update_count: null,
		not_assessed: [],
		system: null,
		release: null,
		restart: null
	}
};
const silent = {
	...machine,
	last_reported_at: '2026-03-10T09:12:01.000000Z',
	seconds_since_report: 18_000,
	is_reporting: false
};
const revoked = { ...silent, revoked_at: '2026-03-10T09:12:02.000000Z' };
const inConflict = { ...machine, conflict_since: '2026-03-10T09:12:02.000000Z' };
const reinstalled = { ...machine, possible_replacement_of: '019b5000-0000-7000-8000-202603090912' };

test('the page takes a list of Machines, also an empty one', async () => {
	for (const machines of [[], [machine, silent, revoked, inConflict, reinstalled]]) {
		page = { machines };
		expect(await getMachines()).toEqual({ data: page });
	}
});

test.each([
	['id', { machines: [machine, { ...machine, id: undefined }] }],
	['name', { machines: [machine, { ...machine, name: 1 }] }],
	['joined_at', { machines: [machine, { ...machine, joined_at: 'no time' }] }],
	['last_reported_at', { machines: [{ ...machine, last_reported_at: 'no time' }] }],
	['seconds_since_report', { machines: [{ ...machine, seconds_since_report: 1.5 }] }],
	['is_reporting', { machines: [{ ...machine, is_reporting: undefined }] }],
	['revoked_at', { machines: [{ ...machine, revoked_at: 'no time' }] }],
	['revoked_at (missing)', { machines: [{ ...machine, revoked_at: undefined }] }],
	['conflict_since', { machines: [{ ...machine, conflict_since: 'no time' }] }],
	['conflict_since (missing)', { machines: [{ ...machine, conflict_since: undefined }] }],
	['possible_replacement_of', { machines: [{ ...machine, possible_replacement_of: 9 }] }],
	[
		'possible_replacement_of (missing)',
		{ machines: [{ ...machine, possible_replacement_of: undefined }] }
	],
	[
		'assessment',
		{ machines: [{ ...machine, assessment: { ...machine.assessment, state: 'good' } }] }
	],
	['assessment (missing)', { machines: [{ ...machine, assessment: undefined }] }],
	['list', { machines: machine }]
])('the page refuses Machines with a wrong %s', async (_, answer) => {
	page = answer;
	expect(await getMachines()).toBeUndefined();
});

const service = { name: 'ssh.service', state: 'active', sub_state: 'running' };
const software = {
	name: 'bash',
	version: '5.2',
	architecture: 'amd64',
	source: 'bash',
	module_stream: null,
	origins: ['Ubuntu'],
	is_held: false,
	offered_version: null,
	not_assessed: null
};
const report = {
	reported_at: '2026-03-10T09:12:00.000000Z',
	agent_version: '0.1.0',
	system: {
		id: 'ubuntu',
		version: '24.04',
		name: 'Ubuntu 24.04',
		architecture: 'x86_64',
		is_image_based: false
	},
	boot_id: 'a boot',
	running_kernel: '6.8.0-1',
	next_kernel: '6.8.0-2',
	other_kernels: ['6.8.0-0'],
	virtual_machines: 0,
	managed_node: null,
	repository_version: null,
	cannot_update: null,
	services: [service],
	packages: [software],
	snaps: [{ name: 'lxd', version: '5' }],
	old_versions: [
		{
			package: 'libssl3t64',
			architecture: 'amd64',
			version: null,
			restart: { needs: 'service_restart', services: ['nginx'], others: [], is_old_kernel: false }
		}
	],
	gaps: [{ part: 'updates', reason: 'no_package_lists' }],
	not_assessed: [{ reason: 'snap', count: 1 }]
};

test.each([
	['a report', {}],
	['a managed node', { managed_node: 'eks', virtual_machines: 2 }],
	[
		'no part',
		{ next_kernel: null, services: null, packages: null, snaps: null, old_versions: null }
	],
	['a repository version', { repository_version: 'latest', cannot_update: 'image_based' }],
	['a module', { packages: [{ ...software, module_stream: 'nginx:1.24' }] }],
	[
		'an update',
		{ packages: [{ ...software, offered_version: '5.3', not_assessed: 'other_source' }] }
	]
])('the page takes an Inventory with %s', async (_, change) => {
	page = { report: { ...report, ...change } };
	expect(await getInventory(machine.id)).toEqual({ data: page });
});

test('the page takes an Inventory before the first report, and no other empty one', async () => {
	page = { report: null };
	expect(await getInventory(machine.id)).toEqual({ data: page });
	page = {};
	expect(await getInventory(machine.id)).toBeUndefined();
});

test.each([
	['reported_at', 'no time'],
	['agent_version', null],
	['system', { ...report.system, name: undefined }],
	['boot_id', 1],
	['running_kernel', null],
	['next_kernel', undefined],
	['other_kernels', undefined],
	['other_kernels', [6]],
	['virtual_machines', '2'],
	['managed_node', 'later'],
	['system', { ...report.system, is_image_based: undefined }],
	['repository_version', undefined],
	['cannot_update', 'later'],
	['cannot_update', undefined],
	['services', [service, { ...service, state: 1 }]],
	['services', undefined],
	['packages', [software, { ...software, origins: 'Ubuntu' }]],
	['packages', [{ ...software, is_held: 'no' }]],
	['packages', [{ ...software, module_stream: undefined }]],
	['packages', [{ ...software, offered_version: undefined }]],
	['packages', [{ ...software, not_assessed: 'later' }]],
	['snaps', [{ name: 'lxd' }]],
	['old_versions', undefined],
	['old_versions', [{ package: 'a', architecture: 'amd64', version: null, restart: null }]],
	['gaps', [{ part: 'later', reason: 'failed' }]],
	['gaps', [{ part: 'snaps', reason: 'later' }]],
	['not_assessed', [{ reason: 'snap', count: '1' }]],
	['not_assessed', undefined]
])('the page refuses an Inventory with a wrong %s', async (field, value) => {
	page = { report: { ...report, [field]: value } };
	expect(await getInventory(machine.id)).toBeUndefined();
});

const activeData = {
	published_at: '2026-12-30T06:20:26.000000Z',
	seconds_since_publication: 3600,
	is_old: false,
	has_files: true
};
const vulnerabilityData = {
	source: 'https://data.example/latest.json',
	active: activeData,
	last_check: { ended_at: '2026-12-30T07:20:26.000000Z', result: 'current' }
};

test.each([
	['data and a check', {}],
	['no data', { active: null }],
	['no check', { active: null, last_check: null }]
])('the page takes Vulnerability Data with %s', async (_, change) => {
	page = { ...vulnerabilityData, ...change };
	expect(await getVulnerabilityData()).toEqual({ data: page });
});

test.each([
	['source', { source: null }],
	['active', { active: undefined }],
	['published_at', { active: { ...activeData, published_at: 'no time' } }],
	['seconds_since_publication', { active: { ...activeData, seconds_since_publication: '1' } }],
	['is_old', { active: { ...activeData, is_old: undefined } }],
	['has_files', { active: { ...activeData, has_files: undefined } }],
	['last_check', { last_check: undefined }],
	['ended_at', { last_check: { ...vulnerabilityData.last_check, ended_at: null } }],
	['result', { last_check: { ...vulnerabilityData.last_check, result: 'later' } }]
])('the page refuses Vulnerability Data with a wrong %s', async (_, change) => {
	page = { ...vulnerabilityData, ...change };
	expect(await getVulnerabilityData()).toBeUndefined();
});
