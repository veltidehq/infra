/** All text of the interface, in one place for a later translation. */
export const text = {
	product: 'infra',
	/** From the open item to the page: "Personal - Settings - Infra". */
	documentTitle: (...names: string[]) => [...names, 'Infra'].join(' - '),
	skipToList: 'Skip to the list',
	skipToDetail: 'Skip to the detail',
	navigation: 'Main',
	backTo: (page: string) => `Back to ${page}`,

	home: {
		title: 'Home',
		summary: 'Infra has no Machines yet.',
		detailTitle: 'Nothing to show yet',
		detail:
			'This version of Infra cannot add a Machine, and nobody can sign in yet. So it finds no vulnerabilities and updates nothing.'
	},
	settings: {
		title: 'Settings',
		summary: 'Your own settings are here.'
	},
	personal: {
		title: 'Personal',
		summary: 'Theme',
		detail: 'These settings apply only to this browser.',
		theme: 'Theme',
		themes: { light: 'Light', dark: 'Dark' },
		notSaved:
			'This browser did not save your choice. The theme changes back when you reload the page.'
	},

	notFound: { title: 'This page does not exist.', documentTitle: 'Page not found' },
	pageFailed: { title: 'Infra cannot show this page.', documentTitle: 'Page failed' },
	goToHome: 'Go to Home',

	server: {
		unreachable: "Infra can't be reached.",
		database: "Infra can't use its database.",
		dataFrom: (time: string) => `What you see is from ${time}.`,
		tryAgain: 'Try again',
		trying: 'Trying…',
		returned: 'Infra is connected again'
	}
};

const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' });
const day = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short' });

/** "09:12" for a time of today, "23 Dec, 09:12" for an earlier day. */
export function timeInWords(time: number, now: number): string {
	const isToday = new Date(time).toDateString() === new Date(now).toDateString();
	return isToday ? clock.format(time) : `${day.format(time)}, ${clock.format(time)}`;
}
