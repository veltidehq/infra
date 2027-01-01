// The pretend numbers of Home, and Machines that are the same ones in each answer, for the browser tests.
import type { components } from '#lib/api/generated/schema.js';
import { type Known, assessed } from './all-findings';
import type { Server } from './built-interface';
import { SEVERITIES } from './listed-findings';
import type { Machine } from './machines';

type Schemas = components['schemas'];

/** From the lists of the pretend server, because the real one has one function for both too. */
export function summaryOf(
	list: (query: string) => Schemas['FindingsByVulnerability']
): Schemas['FindingSummary'] {
	const { counts, machines, accepted_count } = list('');
	return {
		counts,
		machines,
		accepted_count: accepted_count ?? 0,
		exploited_count: list('is_exploited=true').counts.findings,
		severities: SEVERITIES.map((severity) => ({
			severity,
			finding_count: list(`severity=${severity}`).counts.findings
		})),
		groups: list('state=needs_attention').groups
	};
}

/** Plants the Machines in the list and behind the Findings, each one with its assessment. */
export function plantHome(server: Server, machines: Machine[], findings: Known[] = []) {
	server.machines.all = machines;
	const isAssessed = ({ assessment }: Machine) => assessment.state === 'assessed';
	const isWaiting = ({ assessment }: Machine) => assessment.state === 'waiting';
	server.allFindings.machines = machines
		.filter(isAssessed)
		.map(({ id, name }) => ({ ...assessed(name), id }));
	server.allFindings.waiting = machines.filter(isWaiting).length;
	server.allFindings.notAssessed =
		machines.length - server.allFindings.machines.length - server.allFindings.waiting;
	server.allFindings.findings = findings;
}
