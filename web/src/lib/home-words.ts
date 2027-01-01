// The words of Home: what needs somebody, what Infra does not know, the age of the facts, and the steps of a new install.
import { browseWords } from './finding-words.js';
import { countInWords } from './report-words.js';
import { dayAndTimeInWords, durationInWords } from './text.js';

const ofMachines = browseWords.machines;
const ofVulnerabilities = browseWords.vulnerabilities;

export const homeWords = {
	title: 'Home',
	/** Until Infra answers, and when it knows no number. */
	summary: 'What needs you, on all Machines.',
	start: 'Infra can say if your Machines are safe after two steps.',

	/** The words of a link with a number, and then the rest of the sentence. */
	needAttention: (count: number): [string, string] => [
		ofVulnerabilities(count),
		count === 1 ? ' needs attention.' : ' need attention.'
	],
	noneNeedsAttention: 'No vulnerability needs attention.',
	needCheck: (count: number): [string, string] => [
		ofMachines(count),
		count === 1 ? ' needs a check.' : ' need a check.'
	],
	noneNeedsCheck: 'No Machine needs a check.',
	/** When no Machine is assessed. Unknown is never good. */
	notAssessed: (count: number): [string, string] => [
		ofMachines(count),
		count === 1
			? ' is not assessed. Its vulnerabilities are unknown, not absent.'
			: ' are not assessed. Their vulnerabilities are unknown, not absent.'
	],
	allClear: {
		title: 'Nothing needs you today',
		sentence: 'Nothing needs you today.',
		covers: 'This covers',
		/** "all 48 Machines" or "45 of 48 Machines" */
		machines: (assessed: number, all: number) => {
			if (assessed < all) return `${countInWords(assessed)} of ${ofMachines(all)}`;
			return all === 1 ? '1 Machine' : `all ${ofMachines(all)}`;
		},
		detail: 'Infra knows no vulnerability that needs attention, and no Machine that needs a check.'
	},

	attention: {
		title: 'Needs attention',
		review: (count: number) =>
			count === 1 ? 'Review 1 vulnerability' : `Review all ${ofVulnerabilities(count)}`
	},
	check: {
		title: 'Machines to check',
		check: (count: number) => `Check ${ofMachines(count)}`,
		all: (count: number) => `All ${ofMachines(count)} to check`,
		/** After what is wrong with a Machine. */
		since: (words: string, time: string) => `${words}, since ${time}`,
		joined: (words: string, time: string) => `${words} Joined ${time}`
	},
	findings: {
		title: 'Open Findings',
		/** The link, and then the rest of the sentence. */
		accepted: (count: number): [string, string] =>
			count === 1
				? ['1 Accepted Finding', ' is not in these numbers.']
				: [`${countInWords(count)} Accepted Findings`, ' are not in these numbers.'],
		noneAccepted: 'These numbers leave out no Accepted Findings.'
	},

	machines: {
		title: 'Across all Machines',
		states: {
			reporting: 'Reporting',
			'not-reporting': 'Not reporting',
			'not-assessed': 'Not assessed'
		}
	},
	strip: {
		title: 'Age of these facts',
		data: (seconds: number) => `Vulnerability Data ${durationInWords(seconds)} old`,
		noData: 'No Vulnerability Data',
		report: (count: number, all: number) =>
			`${countInWords(count)} of ${ofMachines(all)} ${count === 1 || all === 1 ? 'reports' : 'report'}`,
		silent: (count: number) => `${ofMachines(count)} silent`,
		/** NOTE: the name is text of a Machine. */
		silentOne: (one: {
			name: string;
			revoked_at: string | null;
			seconds_since_report: number | null;
		}) => {
			if (one.revoked_at !== null)
				return `${one.name}: Agent revoked on ${dayAndTimeInWords(one.revoked_at).day}`;
			if (one.seconds_since_report === null) return `${one.name}: no report since it joined`;
			return `${one.name} silent for ${durationInWords(one.seconds_since_report)}`;
		},
		settings: 'Data settings'
	},

	steps: {
		title: 'Two steps to start',
		done: 'Done',
		open: 'To do',
		ask: 'Ask an Administrator.',
		data: {
			title: '1. Vulnerability Data',
			detail: 'Infra compares the packages of each Machine with this data, and gets it by itself.',
			action: 'Open its settings'
		},
		machine: {
			title: '2. Add a Machine',
			detail: 'The Agent on a Machine tells Infra what is installed and what runs.',
			action: 'Add a Machine'
		}
	}
};
