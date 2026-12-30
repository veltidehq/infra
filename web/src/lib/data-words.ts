// The words about the Vulnerability Data, in Settings and on the pages Machines and Findings. A part of `text.ts`.
import type { VulnerabilityData } from './api/client.js';

export type DataCheckResult = NonNullable<VulnerabilityData['last_check']>['result'];

const DAY = 24 * 3600;

export const dataWords = {
	title: 'Vulnerability Data',
	summary: 'Source, age and last check',
	detail:
		'Infra looks for newer data each hour. It uses new data only when the file has the published checksum and Grype can use it.',
	source: 'Source',
	published: 'Published',
	lastCheck: 'Last check',
	/** Before the first check ended. */
	firstCheck: 'The first check runs now.',
	noData: 'None. Nothing is assessed.',
	lost: 'The files are missing on this Server.',
	/** After 7 days. Counted from the publication, because a download today can bring old data. */
	old: (seconds: number) =>
		`The data is ${Math.floor(seconds / DAY)} days old. Newer vulnerabilities are missing here.`,
	failed: 'Infra cannot show its Vulnerability Data.',
	tryAgain: 'Try again',
	trying: 'Trying…',
	results: {
		activated: 'Infra got new data.',
		current: 'The source has no newer data.',
		wrong_checksum: 'Infra refused the file, because it does not have the published checksum.',
		incomplete: 'Infra refused the data, because the source does not have all parts of it.',
		from_the_future:
			'Infra refused the data, because its time is in the future. Look at the clock of the Server too.',
		older: 'Infra refused the data, because it is older than the data that Infra had.',
		unusable: 'Infra refused the data, because Grype cannot use it.',
		no_space: 'The folder of the data on the Server is full. It needs 12 GB.',
		unreachable: 'The source did not answer. Infra tries again after 10 minutes.',
		address_refused: 'Infra never connects to the address to which this source leads.',
		failed: 'The check failed on the Server. The log of the Server has the cause.'
	} satisfies Record<DataCheckResult, string>,

	/** On the pages Machines and Findings. */
	missing: 'No Vulnerability Data yet. Nothing is assessed.',
	open: 'Open its settings',
	ask: 'Ask an Administrator.',
	arrived: 'Infra has Vulnerability Data now.'
};
