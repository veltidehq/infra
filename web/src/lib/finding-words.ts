// The words for Findings, their fix, the offered updates, and what is not assessed.
import type {
	Finding,
	FindingGroup,
	Fixes,
	PackageFindings,
	VulnerabilityDetail
} from './api/client.js';
import {
	type AnyReason,
	type MissingReason,
	countInWords,
	missingInWords,
	notAssessedInWords
} from './report-words.js';
import { needRestart, restartWords } from './restart-words.js';

type Fix = NonNullable<Finding['fix']>;

const ofFindings = (count: number) =>
	count === 1 ? '1 Finding' : `${countInWords(count)} Findings`;
const ofVulnerabilities = (count: number) =>
	count === 1 ? '1 vulnerability' : `${countInWords(count)} vulnerabilities`;
const ofMachines = (count: number) =>
	count === 1 ? '1 Machine' : `${countInWords(count)} Machines`;
const fixedInWords = ({ available }: Fixes, count: number) =>
	available === count ? 'an update fixes all' : `an update fixes ${countInWords(available)}`;
const separated = (count: string, fixes: Fixes, all: number) =>
	[
		count,
		...(fixes.available ? [fixedInWords(fixes, all)] : []),
		...(fixes.installed ? [needRestart(fixes.installed)] : [])
	].join(' · ');

export const findingWords = {
	tabs: {
		label: 'Parts of this Machine',
		overview: 'Overview',
		findings: 'Findings',
		updates: 'Updates'
	},
	/** On each tab. Unknown is never good. */
	noData:
		'Infra has no vulnerability data for this system. Its vulnerabilities are unknown, not absent.',
	noPackages:
		'Infra does not know the packages of this Machine. Its vulnerabilities are unknown, not absent.',
	waiting: 'Infra is matching its packages.',
	releaseEnded: 'This release gets no more security updates.',

	groups: {
		exploited: 'Actively exploited',
		critical: 'Critical',
		high: 'High',
		medium: 'Medium',
		low: 'Low',
		negligible: 'Negligible',
		unknown: 'Unknown'
	} satisfies Record<FindingGroup, string>,
	exploited: 'Actively exploited',
	score: (score: number) => `CVSS ${score.toFixed(1)}`,
	/** The next step. */
	fixes: {
		installed: restartWords.state,
		available: 'Update available',
		held: 'Blocked by a hold on the Machine',
		not_in_sources: "Not in the Machine's package sources",
		not_released: 'Not released yet',
		refused: 'The vendor will not fix this'
	} satisfies Record<Fix, string>,
	installed: 'Installed:',
	/** After the end of a Finding. */
	vulnerable: 'Vulnerable before:',
	removedPackages: 'Removed:',
	/** Which Findings of a Machine the page shows. */
	choice: {
		title: 'State of the Findings',
		now: 'Now',
		fixed: (count: string) => `Fixed ${count}`.trim(),
		confirmed: (count: string) => `Confirmed ${count}`.trim(),
		closed: (count: string) => `Closed ${count}`.trim()
	},

	findings: {
		order:
			'In each group, the package with the highest severity is first. Then the names of the packages and the IDs decide.',
		/** Without this, "Not in the Machine's package sources" would say more than Infra knows. */
		unknownUpdates:
			'Infra does not know the offered updates of this Machine, so an update can be available for more of these Findings. The tab Updates has the reason.',
		none: 'No Findings in the packages that Infra assesses.',
		notAssessed: 'Without an answer, there is no list here.',
		noneWith: {
			fixed: 'No Finding of this Machine waits for its confirmation.',
			confirmed: 'No Finding of this Machine is confirmed.',
			closed: 'New Vulnerability Data closed no Finding of this Machine.'
		},
		/** Above the ended ones. */
		about: {
			fixed:
				'A report showed that no vulnerable version is installed or in use. After 24 hours of reports, a Finding is Confirmed.',
			confirmed:
				'No vulnerable version came back in 24 hours of reports. After that, each report still looks for it.',
			closed:
				'New Vulnerability Data says that these vulnerabilities do not apply to this Machine any more. This proves no fix.'
		},
		earlier: 'These Findings are from an earlier match. They stay until Infra has a new answer.',
		waiting: 'The Findings come after the first match.',
		failed: 'Infra cannot show the Findings.'
	},
	/** "linux · 212 Findings · an update fixes 180" */
	collapsed: (count: number, fixes: PackageFindings['fixes']) =>
		separated(ofFindings(count), fixes, count),
	more: 'Show more',
	pageFailed: 'Infra cannot show these Findings.',

	updates: {
		none: 'The package sources of this Machine offer no newer version.',
		waiting: 'The updates come after the first match.',
		failed: 'Infra cannot show the updates.',
		missing: (reason: MissingReason) =>
			`Infra does not know the offered updates: ${missingInWords[reason]}.`,
		listsFrom: (moment: string) =>
			`The newest package list on this Machine was published on ${moment}.`,
		oldLists: (moment: string) =>
			`The newest package list on this Machine was published on ${moment}. Newer versions are possibly missing here.`,
		order: 'The update that fixes the most serious Finding is first. Then the names decide.',
		versions: (installed: string[], offered: string) => `${installed.join(', ')} to ${offered}`,
		held: 'Blocked by a hold on the Machine',
		notAssessed: 'Not assessed: Infra does not know what this version fixes',
		fixes: (count: number) => (count ? `Fixes ${ofFindings(count)}` : 'Fixes no known Finding')
	},
	tryAgain: 'Try again',
	trying: 'Trying…'
};

/** "14 packages are not assessed: 9 snaps, 5 from another repository." */
export function notAssessedSentence(gaps: { reason: AnyReason; count: number }[]): string {
	const count = gaps.reduce((sum, gap) => sum + gap.count, 0);
	const reasons = gaps.map((gap) => notAssessedInWords[gap.reason](gap.count)).join(', ');
	return `${count === 1 ? '1 package is' : `${countInWords(count)} packages are`} not assessed: ${reasons}.`;
}

/** The words of the page Findings, about all Machines. */
export const browseWords = {
	title: 'Findings',
	summary: 'What to fix first, and where.',
	numbers: (
		counts: { vulnerabilities: number; machines: number; need_attention: number },
		/** Findings that ended, or with an accepted risk. */
		needNothing = false
	) => {
		const all = `${ofVulnerabilities(counts.vulnerabilities)} on ${ofMachines(counts.machines)}.`;
		if (needNothing) return all;
		if (!counts.need_attention) return `${all} None needs attention.`;
		return `${all} ${browseWords.needAttention(counts.need_attention)}.`;
	},
	/** Also a part of the name of the item in the sidebar, after "Findings, ". */
	needAttention: (count: number) =>
		count === 1 ? '1 needs attention' : `${countInWords(count)} need attention`,
	detailTitle: 'What this page shows',
	detail:
		'Open a vulnerability to see what it is, where its fix is, its Machines and its History. A vulnerability needs attention when it is critical or actively exploited.',
	by: { label: 'Order the Findings', cve: 'By CVE', machine: 'By Machine' },
	order: {
		cve: 'Actively exploited first, then the severity, then the number of Machines.',
		/** Without a step that is left, the numbers decide. */
		ended: 'The Machine with the most of these Findings is first.',
		machine:
			'The Machine with the most critical or actively exploited Findings is first. Then the number of all its Findings decides.'
	},
	filters: {
		state: 'State',
		states: {
			'main-list': 'Main List',
			'needs-attention': 'Needs attention',
			'restart-needed': restartWords.state,
			accepted: 'Accepted',
			fixed: 'Fixed',
			confirmed: 'Confirmed',
			closed: 'Closed'
		},
		severity: 'Severity',
		exploited: 'Actively exploited',
		exploitedOnes: { all: 'All', yes: 'Yes', no: 'No' },
		system: 'System',
		all: 'All',
		search: 'Find a CVE or package',
		noMatch: (search: string) => `No vulnerabilities match “${search}”.`,
		clearSearch: 'Clear search',
		noneFits: 'No vulnerability fits these filters.',
		clear: 'Clear the filters',
		onlyGroup: (group: FindingGroup) => `Only the group ${findingWords.groups[group]}.`,
		allGroups: 'Show all groups'
	},
	none: 'Infra knows no open vulnerability in the packages that it assesses.',
	noMachines: 'No Machines yet.',
	openMachines: 'Open Machines',
	/** Both are about the whole install, and unknown is never good. */
	notAssessed: (count: number) =>
		count === 1
			? '1 Machine is not assessed. Its vulnerabilities are unknown, not absent.'
			: `${countInWords(count)} Machines are not assessed. Their vulnerabilities are unknown, not absent.`,
	waiting: (count: number) =>
		count === 1
			? '1 Machine waits for its first match.'
			: `${countInWords(count)} Machines wait for their first match.`,
	onlyWithFix: 'This vendor lists only vulnerabilities that have a fix.',
	vulnerabilities: ofVulnerabilities,
	machines: ofMachines,
	findings: ofFindings,
	/** "linux, kernel, linux-aws and 4 more" */
	packages: (names: string[]) => {
		const [shown, rest] = [names.slice(0, MOST_PACKAGES).join(', '), names.length - MOST_PACKAGES];
		return rest > 0 ? `${shown} and ${countInWords(rest)} more` : shown;
	},
	/** "linux · 212 vulnerabilities · an update fixes 180", without the name. */
	collapsed: (count: number, fixes: Fixes) => separated(ofVulnerabilities(count), fixes, count),
	/** "38 more High" */
	more: (count: number, group: FindingGroup) =>
		`${countInWords(count)} more ${findingWords.groups[group]}`,
	attention: (count: number) => `${countInWords(count)} critical or actively exploited`,
	changed: 'The list changed.',
	update: 'Update the list',
	failed: 'Infra cannot show the Findings.',
	pageFailed: 'Infra cannot show these vulnerabilities.',
	pager: {
		label: 'Pages',
		rows: (first: number, last: number, all: number) =>
			`Rows ${countInWords(first)}–${countInWords(last)} of ${countInWords(all)}`,
		page: (page: number, all: number) => `page ${countInWords(page)} of ${countInWords(all)}`,
		previous: 'Previous page',
		next: 'Next page'
	},
	vendors: {
		ubuntu: 'Ubuntu',
		debian: 'Debian',
		red_hat: 'Red Hat',
		oracle: 'Oracle',
		amazon: 'Amazon'
	} satisfies Record<VulnerabilityDetail['vendors'][number]['vendor'], string>
};

const MOST_PACKAGES = 3;

const systems: Record<string, string> = {
	ubuntu: 'Ubuntu',
	debian: 'Debian',
	rhel: 'RHEL',
	rocky: 'Rocky Linux',
	almalinux: 'AlmaLinux',
	ol: 'Oracle Linux',
	amzn: 'Amazon Linux'
};
/** "Rocky Linux 9". `system` is the ID in `os-release`. */
export const systemInWords = (system: string, release: string): string =>
	`${systems[system] ?? system} ${release}`;

const exception = (words: string) => (count: number) => `${countInWords(count)} ${words}`;
const exceptions: Record<Fix, (count: number) => string> = {
	installed: needRestart,
	available: exception('with an update'),
	held: exception('blocked by a hold'),
	not_in_sources: exception('not in the package sources'),
	not_released: exception('not released yet'),
	refused: exception('that the vendor will not fix')
};
/** The next step for most Machines, and then each exception with its number: "Update available · 3 blocked by a hold". */
export function stepsInWords(fixes: Fixes): string {
	const words = Object.keys(exceptions) as Fix[];
	// The order of the words decides a tie, because the sort keeps it.
	const found = words.filter((fix) => fixes[fix]).sort((one, other) => fixes[other] - fixes[one]);
	const steps = found.map((fix, place) =>
		place ? exceptions[fix](fixes[fix]) : findingWords.fixes[fix]
	);
	return steps.join(' · ');
}
