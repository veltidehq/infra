// The pretend answers about the longest time for an accepted risk, for the browser tests. At the start, it is 12 months.
import type { Route } from '@playwright/test';
import type { components } from '#lib/api/generated/schema.js';
import type { Answer } from './built-interface';
import { NOW, refuse } from './join-proofs';
import { done, refusals } from './server-answers';

type Schemas = components['schemas'];
type Session = Schemas['Session'];

export class PretendRiskSettings {
	months = 12;
	/** The number of each change, also without success. */
	readonly sent: unknown[] = [];
	/** Each of these takes the place of the answer of one operation. */
	answer: Answer | undefined;
	changeAnswer: Answer | undefined;

	/** NOTE: each month has the day of `NOW`, so this needs no last day of a month. */
	get lastDay(): string {
		const day = new Date(NOW);
		day.setUTCMonth(day.getUTCMonth() + this.months);
		return day.toISOString().slice(0, 10);
	}

	handle(route: Route, session: Session | undefined): Promise<void> {
		const isChange = route.request().method() === 'PUT';
		const body = isChange
			? (route.request().postDataJSON() as Schemas['NewAcceptedRiskSettings'])
			: undefined;
		if (body) this.sent.push(body.longest_months);
		const planted = isChange ? this.changeAnswer : this.answer;
		if (planted) return planted(route);
		if (!session) return refuse(refusals.signedOut)(route);
		// The only Role has both permissions, and without a Role there is none.
		if (!session.roles.length) return refuse(refusals.forbidden)(route);
		if (body) {
			const { longest_months: months, ...more } = body;
			const isGood = Number.isInteger(months) && months >= 1 && months <= 24;
			if (!isGood || Object.keys(more).length) return refuse(refusals.invalidRequest)(route);
			this.months = months;
			return route.fulfill({ status: done['PUT /api/v1/settings/accepted-risks'] });
		}
		const json = {
			longest_months: this.months,
			last_day: this.lastDay
		} satisfies Schemas['AcceptedRiskSettings'];
		const headers = { 'cache-control': 'no-store' };
		return route.fulfill({ status: done['GET /api/v1/settings/accepted-risks'], json, headers });
	}
}
