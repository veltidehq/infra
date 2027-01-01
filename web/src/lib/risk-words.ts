// The words for an accepted risk: its chip, its person, reason and end date, the form for a new one, and the lists that leave it out.
import type { AcceptedRisk } from './api/client.js';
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

export const riskWords = {
	chip: 'Risk accepted',
	/** The other decisions about the same row, after the one that ends first. */
	more: (count: number) => `and ${countInWords(count)} more`,
	/** In the History, below "Risk accepted". Always with the year, because an entry stays there after the day. */
	entry: (id: string, until: string, reason: string) => `${id}, until ${lastDay(until)}: ${reason}`,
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
		/** NOTE: only the ends that Infra has. Story 2.11 adds a higher severity and the exploited mark. */
		earlier: 'It ends earlier if the Finding is Fixed or Closed.',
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
		noRight: 'Your Roles do not permit this.',
		back: 'Back to the Overview',
		/** For a screen reader, after the answer. */
		done: (count: number, until: string) =>
			`Risk accepted on ${ofMachines(count)} until ${untilInWords(until)}.`
	}
};

/** "31 December 2027" */
function lastDay(date: string): string {
	return dayWithYear.format(new Date(`${date}T00:00:00Z`));
}
