// The question "Is this the new web-09?" for the browser tests: its words, the parts of the page, and a Machine with it.
import { type Locator, type Page, expect } from '@playwright/test';
import type { Server } from './built-interface';
import { NOW } from './join-proofs';
import { askedAbout, machine, report, reportedAgo } from './machines';

export const QUESTION = 'Is this the new web-09?';
export const REASON =
	'This Machine has the same hardware ID as web-09, which joined on 3 March 2026. Last report of web-09: 5 h ago. Infra starts nothing here until somebody decides.';
export const INTRODUCTION = 'If you answer yes:';
export const EFFECTS = [
	'The record of web-09 continues with this Agent, and its History stays.',
	'The old Agent of web-09 is revoked at once and for good.',
	'Each accepted risk of web-09 and of this Machine ends, and its Finding is in the Main List again.',
	'The facts of this Machine replace the old ones.',
	'The extra record ends, and the page of web-09 opens.'
];
export const NEW_NAME = 'The record gets the name web-10.';
export const CAUTION =
	'Answer yes only if somebody installed or joined web-09 again. A Machine that still runs with the old Agent loses its access.';
export const YES = 'Yes, continue its record';
export const NO = 'No, it is a new Machine';
export const ASK_SOMEBODY = 'Somebody who can manage Machines must decide.';
export const CONTINUED = 'The record of web-09 continues with the new Agent.';
export const KEPT = 'web-09 is a new Machine.';
export const CLOSED = 'Infra does not ask this any more.';

export const list = (page: Page) => page.locator('section#list');
export const detail = (page: Page) => page.locator('main');
export const rows = (page: Page) => list(page).getByRole('listitem');
export const groups = (page: Page) => list(page).getByRole('heading', { level: 2 });
export const title = (page: Page, name = 'web-09') =>
	detail(page).getByRole('heading', { level: 2, name, exact: true });
export const says = (page: Page, sentence: string) =>
	detail(page).getByText(sentence, { exact: true });
export const effects = (page: Page) => detail(page).getByRole('list').getByRole('listitem');
export const yes = (page: Page) => detail(page).getByRole('button', { name: YES, exact: true });
export const no = (page: Page) => detail(page).getByRole('button', { name: NO, exact: true });
export const alert = (page: Page) => page.getByRole('alert');
export const facts = (page: Page) => detail(page).locator('dl');
export const badge = (page: Page, name: string) =>
	page.getByRole('navigation', { name: 'Main' }).getByRole('link', { name, exact: true });
/** What a screen reader says without a move of the focus. */
export const polite = (page: Page, words: string) =>
	page.getByRole('status').filter({ hasText: words });
export const top = async (part: Locator) => (await part.boundingBox())?.y ?? NaN;

export const answersOfAPerson = [
	{
		name: YES,
		button: yes,
		sent: (server: Server) => server.machines.continuations.length
	},
	{
		name: NO,
		button: no,
		sent: (server: Server) => server.machines.refusedReplacements.length
	}
];

/** The old web-09 reported 5 h ago. A new Machine on the same hardware reported just now, and its page is open. */
export async function open(page: Page, server: Server, { name = 'web-09', query = '' } = {}) {
	const old = reportedAgo(machine('web-09', '2026-03-03T14:30:00.123456Z'), 5);
	const one = askedAbout(reportedAgo(machine(name), 0), old);
	server.machines.all = [old, reportedAgo(machine('web-02'), 1), one];
	server.machines.reports.set(old.id, report());
	server.machines.reports.set(one.id, report({ running_kernel: '6.14.0-37-generic' }));
	await page.clock.install({ time: Date.parse(NOW) });
	await page.goto(`/machines/${one.id}${query}`);
	await expect(facts(page)).toContainText('6.14.0-37-generic');
	return { old, one };
}

export const isGone = (page: Page) =>
	expect(says(page, QUESTION).or(yes(page)).or(no(page)).or(effects(page))).toHaveCount(0);
