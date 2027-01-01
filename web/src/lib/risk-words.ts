// The words for an accepted risk: its person, reason and end date, its end, the form for a new one, and the longest time for one.
import type { AcceptedRisk, ReturnedRisk } from './api/client.js';
import { countInWords } from './report-words.js';

const ofMachines = (count: number) =>
	count === 1 ? '1 Machine' : `${countInWords(count)} Machines`;

const FAR_MS = 300 * 24 * 3_600_000;
// The end date is a day in UTC, so that everybody reads the same one.
const day = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });
const dayWithYear = new Intl.DateTimeFormat('en-GB', { dateStyle: 'long', timeZone: 'UTC' });

/** "31 Jan" for the day `2027-01-31`. A day that is far away has its year. */
export function untilInWords(until: string): string {
	const date = new Date(`${until}T00:00:00Z`);
	const isFar = Math.abs(date.getTime() - Date.now()) > FAR_MS;
	return isFar ? `${day.format(date)} ${date.getUTCFullYear()}` : day.format(date);
}

const people: Record<NonNullable<AcceptedRisk>['person'], string> = {
	local_account: 'Local account'
};

/** "Local account, until 31 Jan: Payment freeze". The reason is text of a person, so show it only as text. */
export const riskInWords = ({ person, reason, until }: NonNullable<AcceptedRisk>): string =>
	`${people[person]}, until ${untilInWords(until)}: ${reason}`;

const causes: Record<NonNullable<ReturnedRisk>['cause'], string> = {
	exploited: 'the CVE is actively exploited now.',
	severity: 'its severity increased.',
	person: 'somebody ended the acceptance.',
	record_continued: 'this Machine has a new Agent.',
	time: 'the accepted time ended.'
};

/** "Back since 31 Jan: the accepted time ended.", and "Back since 31 Jan on 2 of 5 Machines: …" for some Machines of a row. */
export function returnedInWords(risk: NonNullable<ReturnedRisk>, count = 1, all = 1): string {
	const where = count < all ? ` on ${countInWords(count)} of ${ofMachines(all)}` : '';
	const isForSeveral = risk.cause === 'record_continued' && count > 1;
	const why = isForSeveral ? 'these Machines have a new Agent.' : causes[risk.cause];
	return `Back since ${untilInWords(risk.since)}${where}: ${why}`;
}

/** What the History says about each change of an accepted risk. */
export const riskActions = {
	risk_accepted: { done: 'Risk accepted', refused: 'Acceptance of a risk refused' },
	risk_ended: {
		done: 'Acceptance of a risk ended',
		refused: 'End of the acceptance of a risk refused'
	},
	acceptance_limit_changed: {
		done: 'Longest time for an accepted risk changed',
		refused: 'Change of the longest time for an accepted risk refused'
	}
};

const inMonths = (count: number) => (count === 1 ? '1 month' : `${count} months`);

export const riskWords = {
	chip: 'Risk accepted',
	/** The other decisions about the same row, after the one that ends first. */
	more: (count: number) => `and ${countInWords(count)} more`,
	/** In the History, below its action. Always with the year, because an entry stays there after the day. */
	entry: (id: string, until: string, reason: string) => `${id}, until ${lastDay(until)}: ${reason}`,
	/** In the History, the new longest time. */
	limitEntry: (months: number) => `At most ${inMonths(months)}`,
	/** An effect of Yes to the question if a new Machine is an older one. */
	endsWithNewAgent: (name: string) =>
		`Each accepted risk of ${name} and of this Machine ends, and its Finding is in the Main List again.`,
	/** "On 2 of 3 Machines" */
	on: (accepted: number, all: number) =>
		accepted === all
			? `On ${ofMachines(all)}`
			: `On ${countInWords(accepted)} of ${ofMachines(all)}`,

	list: {
		leftOut: (count: number) => {
			if (!count) return 'This list leaves out no Accepted Findings.';
			return count === 1
				? '1 Accepted Finding is not in this list.'
				: `${countInWords(count)} Accepted Findings are not in this list.`;
		},
		show: 'Show them',
		/** With the Findings first, because this is the number of the line that opens the list. */
		numbers: (counts: { findings: number; vulnerabilities: number; machines: number }) => {
			const { findings, vulnerabilities } = counts;
			const all =
				findings === 1 ? '1 Accepted Finding' : `${countInWords(findings)} Accepted Findings`;
			const ids =
				vulnerabilities === 1
					? '1 vulnerability'
					: `${countInWords(vulnerabilities)} vulnerabilities`;
			return `${all}: ${ids} on ${ofMachines(counts.machines)}.`;
		},
		/** In place of the sentence that no vulnerability is open. */
		onlyAccepted: 'Each open vulnerability that Infra knows has an accepted risk.'
	},
	machine: {
		choice: (count: string) => `Accepted ${count}`.trim(),
		about:
			'Somebody accepted the risk of these Findings until their end date. They keep their state, and no number of the Findings of now counts them.',
		none: 'No Finding of this Machine has an accepted risk.',
		onlyAccepted: 'Each open Finding that Infra knows on this Machine has an accepted risk.'
	},

	form: {
		title: 'Accept the risk',
		effect:
			'The Findings leave the Main List until the end date, and they keep their state. A Machine that gets this vulnerability later is not accepted.',
		update: (count: number) =>
			count === 1
				? 'An update is available for 1 of these Machines. It removes the risk, and an acceptance only hides it.'
				: `An update is available for ${countInWords(count)} of these Machines. It removes the risk, and an acceptance only hides it.`,
		updateOfOne:
			'An update is available for this Machine. It removes the risk, and an acceptance only hides it.',
		where: 'Where do you accept the risk?',
		/** The other ones can be fixed while the form is open. */
		onAll: (count: number) => (count === 1 ? 'On 1 Machine' : `On all ${ofMachines(count)}`),
		onSome: 'Only on some Machines',
		machines: 'Machines',
		until: (last: string) => `Until when, a day in UTC, at most ${lastDay(last)}`,
		why: 'Why? At most 1,000 characters, shown in the History',
		/** A CVE that is exploited already cannot end it this way. */
		earlier: (isExploited: boolean) =>
			`It ends earlier if the Finding is Fixed or Closed, ${isExploited ? '' : 'if the CVE becomes actively exploited, '}if its severity increases, if somebody ends it, or if the Machine gets a new Agent.`,
		/** Without a chosen Machine, the button has no number. */
		submit: (count: number) => (count ? `Accept on ${ofMachines(count)}` : 'Accept the risk'),
		saved: 'Saved with your name in the History.',
		sending: 'Accepting…',
		problems: {
			where: 'Choose the Machines on which you accept the risk.',
			machines: 'Choose at least one Machine.',
			noDay: 'Enter an end date.',
			wrongDay: (last: string) => `Enter a day from tomorrow to ${lastDay(last)}.`,
			noReason: 'Enter a reason.',
			longReason: (count: number) =>
				`The reason has ${countInWords(count)} characters, and at most 1,000 are possible.`
		},
		nothing:
			'Infra accepted nothing, because no chosen Machine has this vulnerability without an accepted risk any more.',
		nothingLeft: 'No Machine has this vulnerability without an accepted risk.',
		lost: 'Infra gave no useful answer, and possibly has the acceptance. The Machines that are still here have none.',
		refused: 'Infra refused this and accepted nothing. Reload the page and try again.',
		/** It needs the Machines and the longest time. */
		failed: 'Infra cannot show this form.',
		noRight: 'Your Roles do not permit this.',
		back: 'Back to the Overview',
		/** For a screen reader, after the answer. */
		done: (count: number, until: string) =>
			`Risk accepted on ${ofMachines(count)} until ${untilInWords(until)}.`
	},

	/** The decisions that accept the risk of one CVE now. */
	decisions: {
		title: 'Accepted risks',
		on: (count: number) => `On ${ofMachines(count)}`,
		end: 'End now',
		/** For a screen reader, because several rows can have the button. */
		endOf: (until: string) => `End now: the acceptance until ${untilInWords(until)}`,
		effect: (count: number) =>
			count === 1
				? 'The Finding on 1 Machine is in the Main List again at once.'
				: `The Findings on ${ofMachines(count)} are in the Main List again at once.`,
		confirmation: {
			sending: 'Ending…',
			failed: 'Infra did not confirm the end, and possibly has it. Try again.'
		},
		/** For a screen reader. Without a number, because another person or an evaluation can end a part before. */
		ended: 'The acceptance ended.'
	},

	settings: {
		title: 'Actions',
		summary: 'Longest time for an accepted risk',
		label: 'Longest time for an accepted risk, in months from 1 to 24',
		effect: 'It applies to new acceptances. The ones that are there keep their end date.',
		save: 'Save',
		saving: 'Saving…',
		saved: (months: number) => `Saved: at most ${inMonths(months)}.`,
		problem: 'Enter a whole number from 1 to 24.',
		refused: 'Infra refused this and changed nothing. Reload the page and try again.',
		lost: 'Infra gave no useful answer, and possibly has the new number. Try again.',
		failed: 'Infra cannot show this setting.'
	}
};

/** "31 December 2027" */
function lastDay(date: string): string {
	return dayWithYear.format(new Date(`${date}T00:00:00Z`));
}
