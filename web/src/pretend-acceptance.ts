// The accepted risks of the pretend Findings, what is back, and both operations with the checks of the real server.
import type { components } from '#lib/api/generated/schema.js';
import { type AssessedMachine, type Known, isNow, unique } from './listed-findings';

type Schemas = components['schemas'];
export type Risk = NonNullable<Schemas['AcceptedRisk']>;
export type Returned = NonNullable<Schemas['ReturnedRisk']>;

export const risk = (reason = 'Payment freeze', until = '2027-01-31'): Risk => ({
	person: 'local_account',
	reason,
	until
});

/** One risk is one decision, also on several Machines. */
const ids = new WeakMap<Risk, string>();
function decisionId(one: Risk): string {
	const id = ids.get(one) ?? crypto.randomUUID();
	ids.set(one, id);
	return id;
}

export const returned = (cause: Returned['cause'] = 'time', since = '2026-03-01'): Returned => ({
	since,
	cause
});

/** In the order of the contract, which decides between two of one day. */
const CAUSES: Returned['cause'][] = ['exploited', 'severity', 'person', 'record_continued', 'time'];
const isBefore = (one: Returned, other: Returned) =>
	one.since === other.since
		? CAUSES.indexOf(one.cause) - CAUSES.indexOf(other.cause)
		: one.since > other.since
			? -1
			: 1;

/** The newest one of these Findings, and how many of their Machines have it. */
export function newestReturned(findings: Known[]): {
	returned_risk: Returned | null;
	returned_machine_count: number;
} {
	const all = findings
		.filter(isNow)
		.flatMap(({ on, returned }) =>
			on.flatMap((name) => (returned[name] ? [{ name, risk: returned[name] }] : []))
		);
	const [newest] = all.map(({ risk }) => risk).sort(isBefore);
	if (!newest) return { returned_risk: null, returned_machine_count: 0 };
	const same = all.filter(({ risk }) => risk.since === newest.since && risk.cause === newest.cause);
	return {
		returned_risk: newest,
		returned_machine_count: unique(same.map(({ name }) => name)).length
	};
}

/** The decisions that count now, each one with its Machines. */
export const acceptancesOf = (findings: Known[]): Schemas['Acceptance'][] =>
	risksOf(findings).map((one) => {
		const on = findings
			.filter(isNow)
			.flatMap(({ on, accepted }) => on.filter((name) => accepted[name] === one));
		return { ...one, id: decisionId(one), machine_count: unique(on).length };
	});

/** Ends a decision now. `false` when this CVE has none with this ID. */
export function endDecision(
	id: string,
	acceptance: string,
	findings: Known[],
	today: string
): boolean {
	const own = findings.filter((one) => one.id === id);
	const decision = risksOf(own).find((one) => decisionId(one) === acceptance);
	for (const { accepted, returned: back } of own)
		for (const name of Object.keys(accepted).filter((name) => accepted[name] === decision)) {
			delete accepted[name];
			back[name] = returned('person', today);
		}
	return decision !== undefined;
}

/** The part of a Finding with an accepted risk, or the other part. Each part has only its own Machines. */
export const partOf = (one: Known, isAccepted: boolean): Known => ({
	...one,
	on: one.on.filter((name) => name in one.accepted === isAccepted)
});

/** The decisions about these Findings. The one that ends first is first. */
export function risksOf(findings: Known[]): Risk[] {
	const all = findings
		.filter(isNow)
		.flatMap(({ on, accepted }) => on.map((name) => accepted[name]));
	const known = unique(all.filter((one) => one !== undefined));
	return known.sort((one, other) => (one.until < other.until ? -1 : 1));
}

/** `null` when one Finding of now on this Machine is not accepted. */
export function riskOn(name: string, findings: Known[]): Risk | null {
	const own = findings.filter((one) => isNow(one) && one.on.includes(name));
	const isWhole = own.length > 0 && own.every(({ accepted }) => name in accepted);
	return (isWhole && risksOf(own.map((one) => ({ ...one, on: [name] })))[0]) || null;
}

/** The number of the accepted Machines, or the code of the refusal. */
export function accept(
	id: string,
	body: Schemas['NewRiskAcceptance'],
	findings: Known[],
	machines: AssessedMachine[],
	{ today, last }: { today: string; last: string }
): number | 'invalidAcceptance' | 'dayNotPermitted' | 'noVulnerability' {
	const { machine_ids, until, reason } = body;
	const isGood =
		Object.keys(body).sort().join() === 'machine_ids,reason,until' &&
		machine_ids.length > 0 &&
		reason.trim() !== '' &&
		[...reason.trim()].length <= 1000 &&
		/^\d{4}-\d\d-\d\d$/.test(until);
	if (!isGood) return 'invalidAcceptance';
	if (until <= today || until > last) return 'dayNotPermitted';
	const own = findings.filter((one) => one.id === id);
	if (!own.length) return 'noVulnerability';
	const chosen = machines.filter(({ id }) => machine_ids.includes(id)).map(({ name }) => name);
	const decision = risk(reason.trim(), until);
	const accepted = own.filter(isNow).flatMap((one) => {
		const names = partOf(one, false).on.filter((name) => chosen.includes(name));
		for (const name of names) {
			one.accepted[name] = decision;
			delete one.returned[name];
		}
		return names;
	});
	return unique(accepted).length;
}
