// All text of the interface, in one place for a later translation.
import { missingPartInWords } from './report-words.js';

export const text = {
	product: 'infra',
	/** From the open item to the page: "Personal - Settings - Infra". */
	documentTitle: (...names: string[]) => [...names, 'Infra'].join(' - '),
	skipToList: 'Skip to the list',
	skipToDetail: 'Skip to the detail',
	navigation: 'Main',
	backTo: (page: string) => `Back to ${page}`,
	cancel: 'Cancel',
	removed: 'removed',
	/** The second button of each confirmation in place. */
	confirmation: { confirm: 'Confirm', tryAgain: 'Try again' },

	home: {
		title: 'Home',
		summary: 'Your Machines are on the page Machines.',
		detailTitle: 'What this version shows',
		detail:
			'The page Findings shows what to fix first, and where. Open a Machine to see its Findings and the updates that its package sources offer. This version of Infra installs no update.'
	},
	machines: {
		title: 'Machines',
		summary: 'Each Machine that joined Infra is here.',
		detailTitle: 'What this page shows',
		detail:
			'Open a Machine to see its Findings, its updates, its system, its services and its packages. A Machine that joins again is a new one here. On the same hardware, Infra asks if it is the old one.',
		none: 'No Machines yet.',
		ask: 'Ask an Administrator to add one.',
		joinedOn: 'Joined on',
		/** For a screen reader, when the first ones appear. */
		joined: (names: string[]) =>
			names.length === 1 ? `${names[0]} joined` : `${names.length} Machines joined`,
		newOnes: (count: number) =>
			count === 1 ? '1 new Machine joined' : `${count} new Machines joined`,
		moved: (count: number) => (count === 1 ? '1 Machine changed' : `${count} Machines changed`),
		removedOnes: (count: number) =>
			count === 1 ? '1 Machine was removed' : `${count} Machines were removed`,
		/** For a screen reader, after the person removed it. */
		removed: (name: string) => `${name} was removed`,
		/** Several kinds of change together. */
		changes: (count: number) => `${count} changes in the list`,
		groups: {
			toCheck: 'To check',
			restartNeeded: 'Restart needed',
			updatesAvailable: 'Updates available',
			upToDate: 'Up to date',
			notAssessed: 'Not assessed'
		},
		lastReport: (ago: string) => `Last report ${ago}`,
		/** Before the other words of a row. The page of the Machine has the whole sentence. */
		releaseEnded: 'Release ended',
		/** Why a Machine is in Not assessed, before its last report. */
		unknown: {
			waiting: 'Not matched yet',
			no_data: 'No vulnerability data',
			no_packages: 'Packages unknown',
			no_updates: 'Updates unknown'
		},
		notReporting: (ago: string) => `Not reporting. Last report ${ago}`,
		neverReported: 'Not reporting. No report since it joined',
		revokedOn: (day: string) => `Agent revoked on ${day}`,
		inConflict: 'Two Agents use this identity',
		isTheNew: (name: string) => `Is this the new ${name}?`,
		/** In the place of the last report, until the person updates the list. */
		isRemoved: 'Removed',
		/** A part of the name of the item in the sidebar, after "Machines, ". */
		toCheck: (count: number) => (count === 1 ? '1 needs a check' : `${count} need a check`),
		/** For a screen reader, after a change of the filters. */
		count: (count: number) => (count === 1 ? '1 Machine' : `${count} Machines`),
		filters: {
			state: 'State',
			states: {
				all: 'All',
				'to-check': 'To check',
				reporting: 'Reporting',
				'not-reporting': 'Not reporting',
				'restart-needed': 'Restart needed',
				'updates-available': 'Updates available',
				'up-to-date': 'Up to date',
				'not-assessed': 'Not assessed',
				'end-of-life': 'End of life'
			},
			search: 'Find a name or system',
			noMatch: (search: string) => `No Machines match “${search}”.`,
			clear: 'Clear search',
			noneInState: 'No Machine has this state.'
		},
		update: 'Update the list',
		failed: 'Infra cannot show the Machines.',
		tryAgain: 'Try again',
		trying: 'Trying…',
		add: 'Add a Machine',
		close: 'Close',
		install: '1. Install the Agent package',
		installDetail: 'The documentation of Infra has the package source and its key.',
		run: '2. Run this command',
		runDetail: 'The command has a proof to join, so create the proof first.',
		create: 'Create a proof to join',
		lost: 'Infra gave no useful answer. The proof is possibly there, and nobody can show it. Press Cancel, and withdraw it in Settings, Joining.',
		/** NOTE: the proof goes through the standard input, because each user of a Machine can see the arguments. */
		command: (proof: string, address: string) =>
			`echo '${proof}' | sudo infra-agent join ${address}`,
		created: {
			title: 'The command for the new Machine',
			onlyNow: 'Infra shows this proof only now. Copy the command before you go on.',
			use: (end: string) =>
				`It works on several Machines until ${end}. Each one must reach the address at the end of the command. Everybody who has the command can add a Machine, and a shell can keep it in its history.`,
			copy: 'Copy',
			copied: 'Copied',
			copyFailed: 'Select the command and copy it.',
			done: 'Done'
		}
	},
	machine: {
		/** Until the list of the Machines gives the name. */
		title: 'Machine',
		notFound: { title: 'Infra did not find this.', documentTitle: 'Machine not found' },
		failed: 'Infra cannot show this Machine.',
		tryAgain: 'Try again',
		trying: 'Trying…',
		noReport: 'There is no report yet. The Agent sends the first one directly after it connects.',
		system: 'System',
		kernel: 'Kernel in use',
		nextKernel: 'Kernel after a reboot',
		otherKernels: 'Other installed kernels',
		otherKernelsNote: 'Infra does not count them, because they do not run.',
		lastReport: 'Last report',
		joined: 'Joined',
		joinedOn: (time: string) => `It joined on ${time}.`,
		stale: (time: string) => `Last report ${time}. What you see is from then.`,
		neverReported: 'Not reporting. This Machine never sent a report.',
		revokedOn: (day: string) => `This Agent was revoked on ${day}. Infra accepts nothing from it.`,
		conflict: {
			warning: 'Two Agents use this identity. Infra starts nothing here.',
			found: (day: string, time: string) =>
				`Infra found this on ${day} at ${time} and takes no more reports. The facts here can be from either Machine. If nobody copied this Machine, somebody else has its key.`,
			how: 'To join again, first on the correct Machine:',
			/** The page shows `code` in the mono font. */
			steps: [
				{
					before: 'Stop the Agent there:',
					code: 'sudo systemctl stop infra-agent',
					after: '.'
				},
				{ before: 'Delete', code: '/var/lib/infra-agent/identity.json', after: ' there.' },
				{
					before: 'Add a Machine here, and run its command there.',
					after: ''
				},
				{
					before:
						'Open the new Machine. When Infra asks if it is this one, answer “Yes, continue its record”. This ends the conflict and the shared key.',
					after: ''
				},
				{
					before: 'When Infra does not ask, it is a new Machine. Then remove this one.',
					after: ''
				},
				{
					before:
						'Only then, on the copy, do steps 1 to 3 and answer “No, it is a new Machine”, or delete the copy.',
					after: ''
				}
			] as { before: string; code?: string; after: string }[]
		},
		/** The question if a new Machine is the older one `name`. */
		replacement: {
			reason: (name: string, day: string, ago: string | undefined) =>
				`This Machine has the same hardware ID as ${name}, which joined on ${day}. ${ago ? `Last report of ${name}: ${ago}. ` : ''}Infra starts nothing here until somebody decides.`,
			ifYes: 'If you answer yes:',
			continues: (name: string) =>
				`The record of ${name} continues with this Agent, and its History stays.`,
			revokes: (name: string) => `The old Agent of ${name} is revoked at once and for good.`,
			replacesFacts: 'The facts of this Machine replace the old ones.',
			renames: (newName: string) => `The record gets the name ${newName}.`,
			ends: (name: string) => `The extra record ends, and the page of ${name} opens.`,
			caution: (name: string) =>
				`Answer yes only if somebody installed or joined ${name} again. A Machine that still runs with the old Agent loses its access.`,
			yes: 'Yes, continue its record',
			no: 'No, it is a new Machine',
			ask: 'Somebody who can manage Machines must decide.',
			failed: 'Infra did not confirm your answer, and possibly has it. Try again.',
			/** For a screen reader, after the answer. */
			continued: (name: string) => `The record of ${name} continues with the new Agent.`,
			kept: (name: string) => `${name} is a new Machine.`,
			closed: 'Infra does not ask this any more.'
		},
		menu: {
			open: 'More',
			openFor: (name: string) => `More for ${name}`,
			revoke: 'Revoke the Agent',
			remove: 'Remove the Machine',
			revocation: {
				sentence:
					'This ends the access of this Agent at once and for good, and the Machine must join again before it can report.',
				sending: 'Revoking…',
				failed: 'Infra did not confirm the revocation. The Agent possibly still has access.',
				done: 'The Agent is revoked.'
			},
			removal: {
				sentence: (name: string) =>
					`This revokes the Agent of ${name} and takes the Machine out of all lists for good, but its History stays.`,
				sending: 'Removing…',
				failed: 'Infra did not confirm the removal. The Machine is possibly still there.'
			}
		},
		agentVersion: 'Agent version',
		virtualMachines: 'Virtual machines',
		running: (count: number) => (count === 0 ? 'None' : `${count} running on this Machine`),
		managedNode: 'Kubernetes node',
		clouds: {
			eks: 'Managed by Amazon EKS',
			aks: 'Managed by Azure AKS',
			gke: 'Managed by Google GKE',
			other: 'Managed by a cloud that this version of Infra does not know'
		},
		repositoryVersion: 'Repository version',
		lockedTo: (version: string) => (version === 'latest' ? 'Not locked' : `Locked to ${version}`),
		cannotUpdate: {
			image_based: 'Infra can read this system but cannot update it. It is image-based.',
			unsupported_system:
				'Infra can read this system but cannot update it. Infra does not support it.'
		},
		services: 'Services',
		packages: 'Packages',
		serviceColumns: ['Service', 'State'],
		packageColumns: [
			'Package',
			'Version',
			'Offered version',
			'Architecture',
			'Source package',
			'Origin',
			'Notes'
		],
		noServices: 'This Machine has no services.',
		noPackages: 'This Machine has no packages.',
		snap: 'Snap',
		held: 'Held',
		moduleStream: (stream: string) => `Module ${stream}`,
		unnamedOrigin: 'A repository without a name',
		noOrigin: 'None',
		/** Why Infra will not assess one package. */
		gaps: {
			snap: 'Not assessed: a snap',
			other_source: 'Not assessed: from another repository',
			unknown_source: 'Not assessed: from an unknown repository',
			unsupported_system: 'Not assessed: Infra does not support this system'
		},
		/** A part that the Agent could not read, with its reason. */
		missing: missingPartInWords
	},
	history: {
		title: 'History',
		summary: 'Nobody can edit or delete an entry. Entries stay for one year.',
		detailTitle: 'What the History keeps',
		detail: [
			'Each sign-in, each sign-out, each new password, each change of a proof to join, each new Machine, each revoked Agent, each removed Machine, each accepted risk and each answer about a Machine that somebody possibly installed again has an entry. So has the start of Infra that makes the identity of the Server, and each identity that two Agents use. A request for a change has one too when Infra refuses its sender, for example because the password was wrong.',
			'Without a session, and for new Agents, Infra keeps ten refusals of one kind in ten minutes. So nobody can fill the History from outside.',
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
			password_set: { done: 'New password set', refused: 'New password refused' },
			join_proof_created: { done: 'Proof to join created', refused: 'New proof to join refused' },
			join_proof_withdrawn: {
				done: 'Proof to join withdrawn',
				refused: 'Withdrawal of a proof to join refused'
			},
			server_identity_created: {
				done: 'Identity of the Server created',
				refused: 'New identity of the Server refused'
			},
			machine_joined: { done: 'Machine joined', refused: 'New Machine refused' },
			agent_revoked: { done: 'Agent revoked', refused: 'Revocation of an Agent refused' },
			machine_removed: { done: 'Machine removed', refused: 'Removal of a Machine refused' },
			identity_conflict: {
				done: 'Identity conflict found',
				refused: 'Identity conflict refused'
			},
			record_continued: {
				done: 'Record of a Machine continued',
				refused: 'Continuation of a record refused'
			},
			replacement_declined: {
				done: 'Kept as a new Machine',
				refused: 'Answer about a new Machine refused'
			},
			risk_accepted: { done: 'Risk accepted', refused: 'Acceptance of a risk refused' }
		},
		people: {
			local_account: 'Local account',
			host_command: 'Command on the host',
			not_signed_in: 'Not signed in',
			infra: 'Infra',
			agent: 'Agent of a Machine'
		},
		/** For a code that is not here, the page uses `unknown`. */
		refusals: {
			sign_in_refused: 'The password was wrong, or no password was set.',
			too_many_attempts: 'There were too many attempts.',
			wrong_origin: 'The request did not come from the address of Infra.',
			signed_out: 'There was no session.',
			forbidden: 'The Roles did not permit this.',
			sign_in_too_old: 'The sign-in was older than 15 minutes.',
			proof_ended: 'The proof to join ended before.',
			proof_withdrawn: 'Somebody withdrew the proof to join.',
			proof_unknown: 'Infra never made this proof to join.',
			unknown: 'Infra did not record the reason.'
		},
		moreCanFollow: 'More refusals of this kind can follow without an entry.'
	},
	settings: {
		title: 'Settings',
		summary: 'The settings of Infra and your own ones are here.'
	},
	joining: {
		title: 'Joining',
		summary: 'Proofs for new Machines',
		detail:
			'A new Machine needs a proof to join Infra. One proof works for several Machines until its end date.',
		create: 'Create a proof to join',
		none: 'There are no proofs to join.',
		failed: 'Infra cannot show the proofs to join.',
		tryAgain: 'Try again',
		trying: 'Trying…',
		kinds: { agent: 'Agent' },
		ends: 'Ends on',
		made: 'Made on',
		endedTitle: 'Ended in the last 30 days',
		ended: 'Ended on',
		withdrawn: 'Withdrawn on',
		machines: (count: number) => {
			if (count === 0) return 'No Machine used it yet';
			return count === 1 ? '1 Machine' : `${count} Machines`;
		},

		needsSignIn: 'This needs a sign-in from the last 15 minutes.',
		signInAgain: 'Sign in again to save this. What you entered stays here.',

		form: {
			title: 'New proof to join',
			end: (zone: string) => `End date and time in ${zone}, at most 365 days from now`,
			submit: 'Create',
			sending: 'Creating…',
			empty: 'Enter a date and a time.',
			notPermitted: 'Enter a time that is in the future and at most 365 days from now.',
			skipped: 'The clocks change at this time and skip it, so enter another one.',
			lost: 'Infra gave no useful answer. The proof is possibly in the list, and nobody can show it. Press Cancel, and withdraw it there.',
			refused: 'Infra refused this and created no proof. Reload the page and try again.'
		},
		created: {
			title: 'The new proof to join',
			onlyNow: 'Infra shows this proof only now. Copy it before you go on.',
			use: (end: string) =>
				`Everybody who has it can let the Agent of a new Machine join until ${end}.`,
			copy: 'Copy',
			copied: 'Copied',
			copyFailed: 'Select the proof and copy it.',
			done: 'Done'
		},
		withdrawal: {
			open: 'Withdraw',
			openFor: (end: string) => `Withdraw the proof that ends on ${end}`,
			sentence: 'No new Machine can join with this proof. Machines that joined stay.',
			sending: 'Withdrawing…',
			failed: 'Infra did not confirm the withdrawal. The proof is possibly still valid.',
			done: 'The proof is withdrawn.'
		}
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

/** "12 min ago" or "5 h ago". Rounds down, so that no report looks older than it is. */
export function agoInWords(seconds: number): string {
	const minutes = Math.floor(seconds / 60);
	if (minutes < 1) return 'less than 1 min ago';
	if (minutes < 60) return `${minutes} min ago`;
	const hours = Math.floor(minutes / 60);
	return hours < 48 ? `${hours} h ago` : `${Math.floor(hours / 24)} days ago`;
}

const clock = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit' });
const fullDay = new Intl.DateTimeFormat('en-GB', { dateStyle: 'long' });
const day = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short' });

/** "09:12" for a time of today, "23 Dec, 09:12" for an earlier day. */
export function timeInWords(time: number, now: number): string {
	const isToday = new Date(time).toDateString() === new Date(now).toDateString();
	return isToday ? clock.format(time) : `${day.format(time)}, ${clock.format(time)}`;
}

const YEAR_NEEDED_MS = 300 * 24 * 3_600_000;

/** "23 Dec", in the time zone of the browser. An older day has its year, or it would look like one of this year. */
export function shortDayInWords(time: string): string {
	const date = new Date(time);
	const isOld = Date.now() - date.getTime() > YEAR_NEEDED_MS;
	return isOld ? `${day.format(date)} ${date.getFullYear()}` : day.format(date);
}

/** "10 March 2026" and "09:12", in the time zone of the browser. */
export function dayAndTimeInWords(time: string): { day: string; time: string } {
	const date = new Date(time);
	return { day: fullDay.format(date), time: clock.format(date) };
}

/** "10 March 2026, 09:12", in the time zone of the browser. */
export function momentInWords(moment: string): string {
	const { day, time } = dayAndTimeInWords(moment);
	return `${day}, ${time}`;
}

/** The reason of a refusal, from its code in the History. */
export function refusalInWords(code: string): string {
	const { refusals } = text.history;
	return Object.hasOwn(refusals, code) ? refusals[code as keyof typeof refusals] : refusals.unknown;
}
