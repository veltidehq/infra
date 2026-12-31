// An accepted risk of the pretend Findings: who accepted it on which Machines, and the operation with the checks of the real server.
import type { components } from '#lib/api/generated/schema.js';
import { type AssessedMachine, type Known, isNow, unique } from './listed-findings';

type Schemas = components['schemas'];
export type Risk = NonNullable<Schemas['AcceptedRisk']>;

export const risk = (reason = 'Payment freeze', until = '2027-01-31'): Risk => ({
	person: 'local_account',
	reason,
	until
});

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

/** `undefined` when one Finding of now on this Machine is not accepted. */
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
	today: string
): number | 'invalidAcceptance' | 'dayNotPermitted' | 'noVulnerability' {
	const { machine_ids, until, reason } = body;
	const isGood =
		Object.keys(body).sort().join() === 'machine_ids,reason,until' &&
		machine_ids.length > 0 &&
		reason.trim() !== '' &&
		[...reason.trim()].length <= 1000 &&
		/^\d{4}-\d\d-\d\d$/.test(until);
	if (!isGood) return 'invalidAcceptance';
	const last = `${Number(today.slice(0, 4)) + 1}${today.slice(4)}`;
	if (until <= today || until > last) return 'dayNotPermitted';
	const own = findings.filter((one) => one.id === id);
	if (!own.length) return 'noVulnerability';
	const chosen = machines.filter(({ id }) => machine_ids.includes(id)).map(({ name }) => name);
	const decision = risk(reason.trim(), until);
	const accepted = own.filter(isNow).flatMap((one) => {
		const names = partOf(one, false).on.filter((name) => chosen.includes(name));
		for (const name of names) one.accepted[name] = decision;
		return names;
	});
	return unique(accepted).length;
}
