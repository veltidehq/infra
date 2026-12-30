// Browser tests: the page History, its pages of 25 entries, and the answers that give no entries.
import type { Locator, Page } from '@playwright/test';
import {
	type Answer,
	type HistoryEntry,
	PASSWORD,
	answers,
	countLime,
	countLimeButtons,
	expect,
	expectSeen,
	historyEntries,
	historyEntry as entry,
	hold,
	test
} from './built-interface';

const SUMMARY = 'Nobody can edit or delete an entry. Entries stay for one year.';
const NO_ENTRIES = 'There are no entries yet.';
const FAILED = 'Infra cannot show the entries.';
const NOT_READABLE = 'Infra does not know the entry in this address.';
const MORE_CAN_FOLLOW = 'More refusals of this kind can follow without an entry.';
/** Each code of a refusal that the Server can write, and what a row says for it. */
const REASONS = {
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
};

const sidebar = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const list = (page: Page) => page.locator('section#list');
const detail = (page: Page) => page.locator('main');
const title = (page: Page) => page.getByRole('heading', { level: 1, name: 'History' });
const rows = (page: Page) => list(page).getByRole('listitem');
const older = (page: Page) => page.getByRole('link', { name: 'Older entries' });
const newest = (page: Page) => page.getByRole('link', { name: 'Newest entries' });
const tryAgain = (page: Page) => page.getByRole('button', { name: 'Try again' });
const busy = (page: Page) =>
	page.locator('section#list[aria-busy=true], section#list [aria-busy=true]');
/** The bars that stand for the entries until they come. */
const skeleton = (page: Page) => list(page).locator('[aria-hidden=true] div:empty');
/** The titles and the rows of the list, in the order of the page. */
const titlesAndRows = (page: Page) => list(page).getByRole('heading').or(rows(page));
/** Each element of the list, because a link or a text can be lime too. */
const countLimeInList = (page: Page) => countLime(list(page).locator('*'));
const width = async (locator: Locator) => (await locator.boundingBox())?.width;

/** A person can read it after a scroll to it. */
async function expectReadable(locator: Locator) {
	await locator.scrollIntoViewIfNeeded();
	await expectSeen(locator);
}

/** An entry that the contract does not permit, so the answer with it is not from this version of Infra. */
const badEntry =
	(change: Record<string, unknown>): Answer =>
	(route) => {
		const history_entries = historyEntries(1).map((one) => ({ ...one, ...change }));
		return route.fulfill({ json: { history_entries, next_cursor: null } });
	};

test('History is between Machines and Settings, and says that nobody can change an entry', async ({
	page
}) => {
	await page.goto('/');
	const link = sidebar(page).getByRole('link', { name: 'History' });
	const names = ['Home', 'Findings', 'Machines', 'History', 'Settings'];
	await expect(sidebar(page).getByRole('link')).toHaveText(names);
	await link.click();
	await expect(page).toHaveURL('/history');
	await expect(page).toHaveTitle('History - Infra');
	await expect(title(page)).toBeVisible();
	await expect(link).toHaveAttribute('aria-current', 'page');
	await expectSeen(list(page).getByText(SUMMARY, { exact: true }));
	// The detail of one entry is for a later story, so this column says what the History keeps.
	await expect(detail(page).getByRole('heading', { level: 2 })).toBeVisible();
	await expectSeen(detail(page).getByRole('paragraph').first());
	expect(await width(list(page))).toBe(420);

	await expect(rows(page)).toHaveCount(25);
	// A row opens nothing. Lime is for the one main action of a page, and this page has none.
	await expect(rows(page).getByRole('link').or(rows(page).getByRole('button'))).toHaveCount(0);
	expect(await countLimeButtons(page)).toBe(0);
});

test('the entries are below a title for each day, the newest first, and a row says who did what', async ({
	page,
	server
}) => {
	server.history = [
		entry('2026-03-10T09:12:00.000000Z', 'sign_out', 'local_account'),
		entry('2026-03-10T08:05:30.123456Z', 'sign_in', 'local_account'),
		entry('2026-03-10T08:04:59.999999Z', 'sign_in', 'not_signed_in', 'sign_in_refused'),
		entry('2026-03-09T23:30:00.000000Z', 'sign_out', 'not_signed_in', 'wrong_origin', true),
		entry('2026-03-09T14:30:00.000000Z', 'password_set', 'host_command')
	];
	await page.goto('/history');
	await expect(titlesAndRows(page)).toHaveText([
		'History',
		/10 Mar(ch)? 2026/,
		/09:12/,
		/08:05/,
		/08:04/,
		/9 Mar(ch)? 2026/,
		/23:30/,
		/14:30/
	]);
	const said = [
		['Signed out', 'Local account'],
		['Signed in', 'Local account'],
		['Sign-in refused', 'Not signed in', REASONS.sign_in_refused],
		['Sign-out refused', 'Not signed in', REASONS.wrong_origin, MORE_CAN_FOLLOW],
		['New password set', 'Command on the host']
	];
	for (const [number, texts] of said.entries()) {
		const row = rows(page).nth(number);
		for (const text of texts) await expectSeen(row.getByText(text, { exact: true }));
		await expectSeen(row.getByRole('time'));
		// Only a refusal has a reason, and only the entry at the limit says that more can follow.
		await expect(row.getByRole('paragraph')).toHaveCount(texts.length);
		if (!texts.includes(MORE_CAN_FOLLOW)) await expect(row).not.toContainText(MORE_CAN_FOLLOW);
	}
	// The row shows the minute, and the element has the time in a form that HTML permits.
	const time = rows(page).nth(1).getByRole('time');
	await expect(time).toHaveAttribute('datetime', '2026-03-10T08:05:30.123Z');
	// The words of the API are not for a person.
	await expect(list(page)).not.toContainText('_');
	expect(server.historyAsked).toEqual([null]);
});

test('each action and each person has its words', async ({ page, server }) => {
	const said = {
		'join_proof_created local_account': ['Proof to join created', 'Local account'],
		'join_proof_withdrawn local_account': ['Proof to join withdrawn', 'Local account'],
		'server_identity_created infra': ['Identity of the Server created', 'Infra'],
		'machine_joined agent': ['Machine joined', 'Agent of a Machine'],
		'machine_joined agent proof_ended': [
			'New Machine refused',
			'Agent of a Machine',
			REASONS.proof_ended
		],
		'agent_revoked local_account': ['Agent revoked', 'Local account'],
		'agent_revoked not_signed_in wrong_origin': [
			'Revocation of an Agent refused',
			'Not signed in',
			REASONS.wrong_origin
		],
		'machine_removed local_account': ['Machine removed', 'Local account'],
		'machine_removed not_signed_in signed_out': [
			'Removal of a Machine refused',
			'Not signed in',
			REASONS.signed_out
		],
		'identity_conflict infra': ['Identity conflict found', 'Infra'],
		'record_continued local_account': ['Record of a Machine continued', 'Local account'],
		'record_continued not_signed_in signed_out': [
			'Continuation of a record refused',
			'Not signed in',
			REASONS.signed_out
		],
		'replacement_declined local_account': ['Kept as a new Machine', 'Local account'],
		'replacement_declined not_signed_in wrong_origin': [
			'Answer about a new Machine refused',
			'Not signed in',
			REASONS.wrong_origin
		],
		'join_proof_created not_signed_in signed_out': ['New proof to join refused', 'Not signed in'],
		'join_proof_withdrawn local_account sign_in_too_old': [
			'Withdrawal of a proof to join refused',
			'Local account',
			REASONS.sign_in_too_old
		]
	};
	type Words = [HistoryEntry['action'], HistoryEntry['person'], string?];
	server.history = Object.keys(said).map((words, number) => {
		const [action, person, refusal] = words.split(' ') as Words;
		return entry(`2026-03-10T09:${59 - number}:00.000000Z`, action, person, refusal);
	});
	await page.goto('/history');
	await expect(rows(page)).toHaveCount(Object.keys(said).length);
	for (const [number, texts] of Object.values(said).entries()) {
		for (const text of texts) {
			await expectReadable(rows(page).nth(number).getByText(text, { exact: true }));
		}
	}
});

test('each refusal has its reason in words', async ({ page, server }) => {
	const codes = Object.keys(REASONS);
	server.history = codes.map((code, number) =>
		entry(`2026-03-10T09:${59 - number}:00.000000Z`, 'sign_in', 'not_signed_in', code)
	);
	// The page has no words for this code, for example during an upgrade.
	server.history.push(
		entry('2026-03-10T08:00:00.000000Z', 'sign_in', 'not_signed_in', 'a_later_code')
	);
	await page.goto('/history');
	await expect(rows(page)).toHaveCount(codes.length + 1);
	await expectReadable(rows(page).last().getByText(REASONS.unknown, { exact: true }));
	for (const [number, reason] of Object.values(REASONS).entries()) {
		await expectReadable(rows(page).nth(number).getByText(reason, { exact: true }));
	}
});

test.describe('in a time zone that is not UTC', () => {
	test.use({ timezoneId: 'Pacific/Auckland' });

	test('an entry has the day and the time of the browser', async ({ page, server }) => {
		// One day in UTC, and two days 13 hours to the east.
		server.history = [
			entry('2026-03-09T23:30:00.000000Z', 'sign_in', 'local_account'),
			entry('2026-03-09T11:00:00.000000Z', 'sign_in', 'local_account'),
			entry('2026-03-09T10:59:00.000000Z', 'sign_out', 'local_account'),
			entry('2026-03-09T09:00:00.000000Z', 'sign_in', 'local_account')
		];
		await page.goto('/history');
		const days = [/10 Mar(ch)? 2026/, /12:30/, /00:00/, /9 Mar(ch)? 2026/, /23:59/, /22:00/];
		await expect(titlesAndRows(page)).toHaveText(['History', ...days]);
	});
});

test('more than 25 entries are on pages, and the page is in the address', async ({
	page,
	server
}) => {
	server.history = historyEntries(55);
	const [second, third] = [24, 49].map((last) => server.history[last]?.id ?? 'no entry');
	await page.goto('/history');
	await expect(rows(page)).toHaveCount(25);
	await expect(rows(page).first()).toContainText('09:12');
	await expect(newest(page)).toHaveCount(0);

	await older(page).click();
	await expect(rows(page).first()).toContainText('08:12');
	await expect(rows(page)).toHaveCount(25);
	// The reader starts at the top of the new entries.
	await expect(title(page)).toBeFocused();
	await expect(newest(page)).toHaveCount(1);
	await expect(page).not.toHaveURL('/history');
	expect(server.historyAsked).toEqual([null, second]);

	await older(page).click();
	await expect(rows(page).first()).toContainText('07:12');
	await expect(rows(page)).toHaveCount(5);
	await expect(title(page)).toBeFocused();
	await expect(older(page)).toHaveCount(0);
	await expect(newest(page)).toHaveCount(1);
	expect(await countLimeInList(page)).toBe(0);
	expect(server.historyAsked).toEqual([null, second, third]);

	server.historyAsked = [];
	await page.reload();
	await expect(rows(page)).toHaveCount(5);
	await page.goBack();
	await expect(rows(page).first()).toContainText('08:12');
	await page.goBack();
	await expect(rows(page).first()).toContainText('09:12');
	await page.goForward();
	await expect(rows(page).first()).toContainText('08:12');
	await newest(page).click();
	await expect(rows(page).first()).toContainText('09:12');
	await expect(rows(page)).toHaveCount(25);
	await expect(page).toHaveURL('/history');
	await expect(title(page)).toBeFocused();
	expect(server.historyAsked).toEqual([third, second, null, second, null]);
});

test('the page shows a skeleton until the answer, and says when there is no entry', async ({
	page,
	server
}) => {
	server.history = [];
	const entries = hold((route) => server.handle(route));
	server.historyAnswer = entries.answer;
	await page.goto('/history');
	await expect(busy(page)).toHaveCount(1);
	await expectSeen(skeleton(page).first());
	await expectSeen(skeleton(page).last());
	const colour = (locator: Locator) =>
		locator.evaluate((element) => getComputedStyle(element).backgroundColor);
	expect(await colour(skeleton(page).first())).not.toBe(await colour(list(page)));
	await expectSeen(list(page).getByText(SUMMARY, { exact: true }));
	await expect(rows(page)).toHaveCount(0);
	await expect(page.getByText(NO_ENTRIES)).toHaveCount(0);
	await expect(page.getByRole('alert')).toHaveCount(0);

	server.historyAnswer = undefined;
	entries.release();
	await expectSeen(list(page).getByText(NO_ENTRIES, { exact: true }));
	await expect(busy(page)).toHaveCount(0);
	await expect(skeleton(page)).toHaveCount(0);
	await expect(rows(page)).toHaveCount(0);
	await expect(older(page).or(newest(page))).toHaveCount(0);
});

for (const { name, answer } of [
	{ name: 'a database that is away', answer: answers.databaseDown },
	{ name: 'a page of a proxy', answer: answers.proxyPage },
	{ name: 'an answer of another program', answer: answers.otherProgram },
	{ name: 'an entry without its person', answer: badEntry({ person: undefined }) },
	// Without the alert, the page has no words for the action, or cannot say the day, and fails.
	{ name: 'an entry with an action of a later version', answer: badEntry({ action: 'later' }) },
	{ name: 'an entry with a time that is no time', answer: badEntry({ occurred_at: 'no time' }) },
	{ name: 'no answer in 5 s', answer: answers.silence }
]) {
	test(`${name} gives an alert with Try again`, async ({ page, server }) => {
		server.historyAnswer = answer;
		await page.goto('/history');
		// The page waits 5 s for an answer.
		await expect(page.getByRole('alert')).toBeVisible({ timeout: 15_000 });
		await expect(page.getByRole('alert')).toHaveText(FAILED);
		await expectSeen(page.getByRole('alert'));
		// Try again is the only button of this page, and it is not the lime one either.
		await expectSeen(tryAgain(page));
		expect(await countLimeButtons(page)).toBe(0);
		await expect(rows(page)).toHaveCount(0);
		await expect(page.getByText(NO_ENTRIES)).toHaveCount(0);
		server.historyAnswer = undefined;
		await tryAgain(page).click();
		await expect(rows(page)).toHaveCount(25);
		await expect(page.getByRole('alert')).toHaveCount(0);
		// The button with the focus went away.
		await expect(title(page)).toBeFocused();
		expect(server.historyAsked).toEqual([null, null]);
	});
}

test('Try again asks one time, says that it tries, and says a second failure again', async ({
	page,
	server
}) => {
	const trying = page.getByRole('button', { name: 'Trying…' });
	server.historyAnswer = answers.databaseDown;
	await page.goto('/history');
	const first = await page.getByRole('alert').elementHandle();
	const entries = hold(answers.databaseDown);
	server.historyAnswer = entries.answer;
	await tryAgain(page).focus();
	await page.keyboard.press('Enter');
	await expectSeen(trying);
	expect(await countLimeInList(page)).toBe(0);
	await expect(trying).toHaveAttribute('aria-disabled', 'true');
	await page.keyboard.press('Enter');

	entries.release();
	await expect(tryAgain(page)).toBeFocused();
	await expect(tryAgain(page)).toHaveAttribute('aria-disabled', 'false');
	expect(server.historyAsked).toEqual([null, null]);
	// A screen reader says the sentence again only when the alert is a new element.
	await expect(page.getByRole('alert')).toHaveText(FAILED);
	expect(await first?.evaluate((alert) => alert.isConnected)).toBe(false);
});

test('an address that Infra refuses gives an alert with a link to the newest entries', async ({
	page,
	server
}) => {
	await page.goto('/history');
	await older(page).click();
	await expect(rows(page)).toHaveCount(5);
	// The address stays, and Infra does not know its entry any more.
	server.history = [entry('2026-03-11T07:00:00.000000Z', 'sign_in', 'local_account')];
	await page.reload();
	// The page has its own sentence. The one of the server is not for a person.
	await expect(page.getByRole('alert')).toHaveText(NOT_READABLE);
	await expectSeen(page.getByRole('alert'));
	expect(await countLimeInList(page)).toBe(0);
	await expect(rows(page)).toHaveCount(0);
	await expect(tryAgain(page)).toHaveCount(0);
	await newest(page).click();
	await expect(rows(page)).toHaveCount(1);
	await expect(page).toHaveURL('/history');
	await expect(page.getByRole('alert')).toHaveCount(0);
});

test('a session that ended while the page was open leads to the sign-in page and back', async ({
	page,
	server
}) => {
	server.historyAnswer = answers.networkError;
	await page.goto('/history');
	await expect(page.getByRole('alert')).toBeVisible();
	const sessionAsked = server.sessionAsked;
	server.historyAnswer = undefined;
	server.session = undefined;
	// No page change, so only the refusal of the entries tells the page that the session ended.
	await tryAgain(page).click();
	await expectSeen(page.getByText('Your session ended.'));
	await expect(sidebar(page)).toHaveCount(0);
	expect(server.sessionAsked).toBeGreaterThan(sessionAsked);

	await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
	await page.getByRole('button', { name: 'Sign in' }).click();
	await expect(rows(page)).toHaveCount(25);
	await expect(page).toHaveURL('/history');
});

for (const size of [
	{ width: 1023, height: 900 },
	{ width: 320, height: 640 }
]) {
	test(`a window of ${size.width}px shows the entries and then the detail, with nothing cut off`, async ({
		page,
		server
	}) => {
		const refusals = Object.keys(REASONS).map((code, number) =>
			entry(`2026-03-10T10:${59 - number}:00.000000Z`, 'sign_out', 'not_signed_in', code, true)
		);
		server.history = [...refusals, ...historyEntries(30)];
		await page.setViewportSize(size);
		await page.goto('/history');
		await expect(rows(page)).toHaveCount(25);
		await expectReadable(list(page).getByRole('heading', { name: /10 Mar(ch)? 2026/ }));
		const first = rows(page).first();
		for (const text of ['Sign-out refused', 'Not signed in', '10:59', MORE_CAN_FOLLOW]) {
			await expectReadable(first.getByText(text, { exact: true }));
		}
		for (const reason of Object.values(REASONS)) await expectReadable(list(page).getByText(reason));
		// `expectReadable` does not see a text that its own box cuts off.
		const texts = rows(page).getByRole('paragraph').or(rows(page).getByRole('time'));
		const cutOff = await texts.evaluateAll((elements) =>
			elements
				.filter((one) => one.scrollWidth > one.clientWidth || one.scrollHeight > one.clientHeight)
				.map((one) => one.textContent)
		);
		expect(cutOff).toEqual([]);
		await expectReadable(older(page));
		await expectReadable(list(page).getByText(SUMMARY, { exact: true }));
		await expect(detail(page).getByRole('paragraph')).toHaveCount(3);
		for (const paragraph of await detail(page).getByRole('paragraph').all()) {
			await expectReadable(paragraph);
		}
		const above = await list(page).boundingBox();
		const below = await detail(page).boundingBox();
		expect(below?.y).toBeGreaterThanOrEqual((above?.y ?? 0) + (above?.height ?? Infinity));
		const [content, visible] = await page.evaluate(() => {
			const root = document.documentElement;
			return [root.scrollWidth, root.clientWidth];
		});
		expect(content).toBeLessThanOrEqual(visible ?? 0);
	});
}
