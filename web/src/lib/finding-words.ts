// The words for Findings, their fix, the offered updates, and what is not assessed.
import type { Finding, FindingGroup, PackageFindings } from './api/client.js';
import {
	type AnyReason,
	type MissingReason,
	countInWords,
	missingInWords,
	notAssessedInWords
} from './report-words.js';

const ofFindings = (count: number) =>
	count === 1 ? '1 Finding' : `${countInWords(count)} Findings`;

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
	fixes: {
		available: 'Update available',
		held: 'Blocked by a hold on the Machine',
		not_in_sources: "Not in the Machine's package sources",
		not_released: 'Not released yet',
		refused: 'The vendor will not fix this'
	} satisfies Record<Finding['fix'], string>,
	openSince: (day: string) => `Open since ${day}`,
	installed: 'Installed:',

	findings: {
		order:
			'In each group, the package with the highest severity is first. Then the names of the packages and the IDs decide.',
		/** Without this, "Not in the Machine's package sources" would say more than Infra knows. */
		unknownUpdates:
			'Infra does not know the offered updates of this Machine, so an update can be available for more of these Findings. The tab Updates has the reason.',
		none: 'No Findings in the packages that Infra assesses.',
		notAssessed: 'Without an answer, there is no list here.',
		earlier: 'These Findings are from an earlier match. They stay until Infra has a new answer.',
		waiting: 'The Findings come after the first match.',
		failed: 'Infra cannot show the Findings.'
	},
	/** "linux · 212 Findings · an update fixes 180" */
	collapsed: (count: number, fixes: PackageFindings['fixes']) => {
		const { available } = fixes;
		const fixed =
			available === count ? 'an update fixes all' : `an update fixes ${countInWords(available)}`;
		return available ? `${ofFindings(count)} · ${fixed}` : ofFindings(count);
	},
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
