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
			'This version of Infra cannot add a Machine. So it finds no vulnerabilities and updates nothing.'
	},
	history: {
		title: 'History',
		summary: 'Nobody can edit or delete an entry. Entries stay for one year.',
		detailTitle: 'What the History keeps',
		detail: [
			'Each sign-in, each sign-out and each new password has an entry. A request to change something that Infra refused has one too.',
			'Without a session, Infra keeps ten refusals of one kind in ten minutes. So nobody can fill the History from outside.',
			'The days and the times are in the time zone of this browser.'
		],
		none: 'There are no entries yet.',
		failed: 'Infra cannot show the entries.',
		notReadable: 'Infra does not know the entry in this address.',
		tryAgain: 'Try again',
		trying: 'Trying…',
		pages: 'Pages of the History',
		older: 'Older entries',
		newest: 'Newest entries',
		actions: {
			sign_in: { done: 'Signed in', refused: 'Sign-in refused' },
			sign_out: { done: 'Signed out', refused: 'Sign-out refused' },
			password_set: { done: 'New password set', refused: 'New password refused' }
		},
		people: {
			local_account: 'Local account',
			host_command: 'Command on the host',
			not_signed_in: 'Not signed in'
		},
		/** For a code that is not here, the page uses `unknown`. */
		refusals: {
			sign_in_refused: 'The password was wrong, or no password was set.',
			too_many_attempts: 'There were too many attempts.',
			wrong_origin: 'The request did not come from the address of Infra.',
			signed_out: 'There was no session.',
			forbidden: 'The Roles did not permit this.',
			sign_in_too_old: 'The sign-in was older than 15 minutes.',
			unknown: 'Infra did not record the reason.'
		},
		moreCanFollow: 'More refusals of this kind can follow without an entry.'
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

	signIn: {
		title: 'Sign in',
		detail: 'Use the password that the command on the host of the Server showed.',
		name: 'Name',
		/** The server knows only one local account, and does not ask for this name. */
		accountName: 'administrator',
		password: 'Password',
		submit: 'Sign in',
		sending: 'Signing in…',
		ended: 'Your session ended.',
		left: 'You signed out.',
		refused: 'Infra did not accept this password.',
		wrongOrigin:
			'Infra accepts a sign-in only at its own address. Open the address in its setting INFRA_URL.',
		tooMany: (seconds: number | undefined) =>
			`There were too many attempts. Try again in ${seconds ? waitInWords(seconds) : 'some minutes'}.`
	},
	noPassword: {
		title: 'Nobody can sign in yet',
		detail:
			'The local account has no password. Run one of these commands on the host of the Server. It makes a password and shows it one time.',
		withCompose: 'With Compose, in the folder of the Infra repository',
		composeCommand: 'docker compose -f deploy/compose.yaml exec server /infra-server set-password',
		withoutContainer: 'Without a container, with the database settings of the Server',
		command: 'infra-server set-password',
		checkAgain: 'Check again',
		checking: 'Checking…',
		still: 'There is still no password.'
	},
	userMenu: {
		accounts: { local: 'Local account' },
		roles: { administrator: 'Administrator' },
		signOut: 'Sign out',
		signOutFailed: 'Infra did not sign you out. Try again.'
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

/** "1 second" or "15 minutes". Rounds up, so that nobody tries again too early. */
function waitInWords(seconds: number): string {
	const [number, unit] =
		seconds < 60 ? [Math.ceil(seconds), 'second'] : [Math.ceil(seconds / 60), 'minute'];
	return `${number} ${unit}${number === 1 ? '' : 's'}`;
}

const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' });
const fullDay = new Intl.DateTimeFormat('en-GB', { dateStyle: 'long' });
const day = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short' });

/** "09:12" for a time of today, "23 Dec, 09:12" for an earlier day. */
export function timeInWords(time: number, now: number): string {
	const isToday = new Date(time).toDateString() === new Date(now).toDateString();
	return isToday ? clock.format(time) : `${day.format(time)}, ${clock.format(time)}`;
}

/** "10 March 2026" and "09:12", in the time zone of the browser. */
export function dayAndTimeInWords(time: string): { day: string; time: string } {
	const date = new Date(time);
	return { day: fullDay.format(date), time: clock.format(date) };
}

/** The reason of a refusal, from its code in the History. */
export function refusalInWords(code: string): string {
	const { refusals } = text.history;
	return Object.hasOwn(refusals, code) ? refusals[code as keyof typeof refusals] : refusals.unknown;
}
