// The calls for accepted risks: a new acceptance, its end, and the longest time for one.
import { type Answer, ask, askToEnd, client } from './client.js';
import type { components } from './generated/schema.js';
import { isRiskAcceptance, isRiskSettings } from './risk-checks.js';

type Schemas = components['schemas'];
export type RiskAcceptance = Schemas['RiskAcceptance'];
/** A decision that somebody can end. NOTE: its reason is text of a person, so show it only as text. */
export type Acceptance = Schemas['Acceptance'];
/** The limit, and the last day that it permits today by the clock of the Server. */
export type RiskSettings = Schemas['AcceptedRiskSettings'];

/** `until` is a day in UTC. Without a useful answer, Infra possibly has the acceptance. */
export function acceptRisk(
	id: string,
	body: Schemas['NewRiskAcceptance']
): Promise<Answer<RiskAcceptance>> {
	const params = { path: { id } };
	return ask(
		(signal) => client.POST('/api/v1/vulnerabilities/{id}/acceptances', { params, body, signal }),
		isRiskAcceptance
	);
}

/** Ends the decision on all Machines that it still covers. */
export function endAcceptance(id: string, acceptance: string): Promise<Answer<true>> {
	const params = { path: { id, acceptance } };
	return askToEnd((signal) =>
		client.DELETE('/api/v1/vulnerabilities/{id}/acceptances/{acceptance}', { params, signal })
	);
}

export function getRiskSettings(): Promise<Answer<RiskSettings>> {
	return ask((signal) => client.GET('/api/v1/settings/accepted-risks', { signal }), isRiskSettings);
}

export function changeRiskSettings(longest_months: number): Promise<Answer<true>> {
	const body = { longest_months };
	return askToEnd((signal) => client.PUT('/api/v1/settings/accepted-risks', { body, signal }));
}
