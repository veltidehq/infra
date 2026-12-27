// Browser tests: the new proof to join, which Infra shows one time with Copy and keeps in no place.
import type { BrowserContext, Page } from '@playwright/test';
import { PASSWORD, answers, countLimeButtons, expect, expectSeen, test } from './built-interface';
import { NOW, useServerClock } from './join-proofs';

const CREATE_PROOF = 'Create a proof to join';
const SHOWN_NOW = 'Infra shows this proof only now';
const COPY_FAILED = 'Select the proof and copy it';
const NOT_USED = 'No Machine used it yet';
const WEEK_MS = 7 * 86_400_000;

const sidebar = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const detail = (page: Page) => page.locator('main');
const rows = (page: Page) => detail(page).getByRole('listitem');
const createProof = (page: Page) => page.getByRole('button', { name: CREATE_PROOF });
const endField = (page: Page) => detail(page).locator('input[type="datetime-local"]');
const create = (page: Page) => detail(page).getByRole('button', { name: 'Create', exact: true });
const codeBlock = (page: Page) => detail(page).locator('pre, code').first();
const copy = (page: Page) => detail(page).getByRole('button', { name: 'Copy', exact: true });
const copied = (page: Page) => detail(page).getByRole('button', { name: 'Copied', exact: true });
const done = (page: Page) => detail(page).getByRole('button', { name: 'Done', exact: true });
/** What a screen reader says without a move of the focus. */
const polite = (page: Page) => page.getByRole('status');
/** The text of the panel that is in no row of the list. */
const outsideRows = (page: Page) => detail(page).locator('xpath=.//p[not(ancestor::li)]');

/** Creates a proof with the end date that the form proposes, and gives that date. */
async function createOne(page: Page): Promise<string> {
	await expectSeen(createProof(page));
	await createProof(page).click();
	const end = await endField(page).inputValue();
	await create(page).click();
	await expectSeen(codeBlock(page));
	return end;
}

// NOTE: these compare in the test and give only yes or no, so that no message of a failure has a proof.
const secretOf = (token: string) => token.split('.').at(-1) ?? token;
const isShown = async (page: Page, token: string) =>
	(await codeBlock(page).textContent())?.trim() === token;
const hasOneOf = (text: string, tokens: string[]) =>
	tokens.some((token) => text.includes(secretOf(token)));
/** The address, the name of the window, both storages, the state of the browser history and each cookie. */
async function keptText(page: Page, context: BrowserContext): Promise<string> {
	const inPage = await page.evaluate(() =>
		JSON.stringify([
			location.href,
			window.name,
			{ ...localStorage },
			{ ...sessionStorage },
			history.state
		])
	);
	return inPage + JSON.stringify(await context.cookies());
}

test.beforeEach(({ page }) => useServerClock(page));

test('a new proof takes the place of the form, with Copy, and Done goes to the list', async ({
	page,
	context,
	server
}) => {
	await context.grantPermissions(['clipboard-read', 'clipboard-write']);
	await page.goto('/settings/joining');
	const end = await createOne(page);
	const [token = ''] = server.joining.tokens;
	expect(server.joining.tokens).toHaveLength(1);
	expect(await isShown(page, token), 'the code block has exactly the proof').toBe(true);
	await expect(codeBlock(page)).toHaveCSS('font-family', /IBM Plex Mono/);
	// The reader starts at the title of the proof, which is above it.
	await expect(page.getByRole('heading', { name: 'The new proof to join' })).toBeFocused();
	const [above, below] = [
		await page.locator(':focus').boundingBox(),
		await codeBlock(page).boundingBox()
	];
	expect(above?.y).toBeLessThan(below?.y ?? 0);
	await expectSeen(detail(page).getByText(SHOWN_NOW));
	// Who can use it, and until when.
	const until = new RegExp(`17 Mar(ch)? 2026.+${end.slice(11)}`);
	await expectSeen(outsideRows(page).filter({ hasText: /Agent/ }).filter({ hasText: until }));
	await expect(endField(page).or(create(page)).or(createProof(page))).toHaveCount(0);
	// Done is the one lime button. Copy is small and grey.
	expect(await countLimeButtons(page)).toBe(1);
	await expect(page.getByRole('alert')).toHaveCount(0);
	// The request had the end date of the field. London is on UTC on this day.
	expect(server.joining.created.map((sent) => Date.parse(sent))).toEqual([Date.parse(`${end}Z`)]);
	expect(Math.abs(Date.parse(`${end}Z`) - Date.parse(NOW) - WEEK_MS)).toBeLessThanOrEqual(60_000);

	await copy(page).click();
	await expectSeen(copied(page));
	await expect(polite(page).filter({ hasText: 'Copied' }).first()).toBeAttached();
	const pasted = await page.evaluate(() => navigator.clipboard.readText());
	expect(pasted === token, 'the clipboard has exactly the proof').toBe(true);

	await done(page).click();
	await expect(codeBlock(page)).toHaveCount(0);
	await expect(rows(page)).toHaveCount(1);
	const ends = `time[datetime="${new Date(`${end}Z`).toISOString()}"]`;
	await expect(rows(page).locator(ends)).toHaveText(until);
	await expectSeen(rows(page).getByText(NOT_USED, { exact: true }));
	await expectSeen(rows(page).getByRole('button', { name: /^Withdraw/ }));
	await expectSeen(createProof(page));
	await expect(page.locator('body')).not.toBeFocused();
	expect(server.joining.listAsked).toBeGreaterThanOrEqual(2);
	expect(hasOneOf(await page.content(), [token]), 'the list has the proof itself').toBe(false);
});

test('when Copy fails, the page says to select the proof', async ({ page, server }) => {
	await page.addInitScript(() => {
		const refuse = () => Promise.reject(new DOMException('refused', 'NotAllowedError'));
		Object.defineProperty(Clipboard.prototype, 'writeText', { value: refuse });
		Object.defineProperty(Clipboard.prototype, 'write', { value: refuse });
		// The old way to copy fails too.
		Object.defineProperty(document, 'execCommand', { value: () => false });
	});
	await page.goto('/settings/joining');
	await createOne(page);
	await copy(page).click();
	await expectSeen(detail(page).getByText(COPY_FAILED));
	await expect(polite(page).filter({ hasText: COPY_FAILED })).toHaveCount(1);
	await expect(copied(page)).toHaveCount(0);
	await expect(polite(page).filter({ hasText: 'Copied' })).toHaveCount(0);
	// The proof is still there, and it is selected, so the keyboard can copy it.
	const [token = ''] = server.joining.tokens;
	expect(await isShown(page, token), 'the proof stays').toBe(true);
	const selected = await page.evaluate(() => getSelection()?.toString());
	expect(selected === token, 'exactly the proof is selected').toBe(true);
	await expect(codeBlock(page)).not.toHaveCSS('user-select', 'none');
	await expectSeen(done(page));
});

test('a new proof stays also when the list after it does not come', async ({ page, server }) => {
	await page.goto('/settings/joining');
	await expectSeen(createProof(page));
	server.joining.listAnswer = answers.databaseDown;
	await createOne(page);
	await expect(page.getByRole('alert')).toHaveText('Infra cannot show the proofs to join.');
	expect(await isShown(page, server.joining.tokens[0] ?? ''), 'the proof stays').toBe(true);
	await expectSeen(done(page));
});

test('a Copy that fails after Done does nothing', async ({ page }) => {
	await page.addInitScript(() => {
		const refuse = () =>
			new Promise((_, reject) => {
				addEventListener('refuse-copy', () => reject(new DOMException('', 'NotAllowedError')));
			});
		Object.defineProperty(Clipboard.prototype, 'writeText', { value: refuse });
	});
	await page.goto('/settings/joining');
	await createOne(page);
	await copy(page).click();
	await done(page).click();
	await expect(codeBlock(page)).toHaveCount(0);
	// The test fails when the page reports an error.
	await page.evaluate(() => {
		dispatchEvent(new Event('refuse-copy'));
		return new Promise(requestAnimationFrame);
	});
	await expectSeen(createProof(page));
});

test('Infra shows a proof one time: not after Done, a reload, another page or a new sign-in', async ({
	page,
	server
}) => {
	const { tokens } = server.joining;
	const hasProof = async () => hasOneOf(await page.content(), tokens);
	await page.goto('/settings/joining');
	await createOne(page);
	expect(tokens).toHaveLength(1);
	expect(await hasProof(), 'the page has the new proof').toBe(true);

	// Another page and back, without Done.
	await sidebar(page).getByRole('link', { name: 'History' }).click();
	await expect(page).toHaveURL('/history');
	await page.goBack();
	await expect(rows(page)).toHaveCount(1);
	await expect(codeBlock(page)).toHaveCount(0);
	expect(await hasProof(), 'the proof is there after Back').toBe(false);

	// A reload, without Done.
	await createOne(page);
	expect(tokens).toHaveLength(2);
	await page.reload();
	await expect(rows(page)).toHaveCount(2);
	await expect(codeBlock(page)).toHaveCount(0);
	expect(await hasProof(), 'a proof is there after a reload').toBe(false);

	await createOne(page);
	expect(tokens).toHaveLength(3);
	await done(page).click();
	await expect(rows(page)).toHaveCount(3);
	expect(await hasProof(), 'a proof is there after Done').toBe(false);

	// A new sign-in, without Done.
	await createOne(page);
	expect(tokens).toHaveLength(4);
	await sidebar(page).getByRole('button').click();
	await page.getByRole('menuitem', { name: 'Sign out' }).click();
	await page.getByLabel('Password', { exact: true }).fill(PASSWORD);
	await page.getByRole('button', { name: 'Sign in' }).click();
	await expect(page).toHaveURL('/settings/joining');
	await expect(rows(page)).toHaveCount(4);
	await expect(codeBlock(page)).toHaveCount(0);
	expect(await hasProof(), 'a proof is there after a new sign-in').toBe(false);
});

test('a page that the browser keeps for Back does not have the proof', async ({ page, server }) => {
	await page.goto('/settings/joining');
	await createOne(page);
	// The browser of the test does not keep a page, so this is only the event of a page that it keeps.
	await page.evaluate(() =>
		window.dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true }))
	);
	await expect(codeBlock(page)).toHaveCount(0);
	expect(hasOneOf(await page.content(), server.joining.tokens), 'the page has it').toBe(false);
	await expectSeen(createProof(page));
});

test('a proof is never in the address, the storage of the browser, a cookie or the console', async ({
	page,
	context,
	server
}) => {
	const { tokens } = server.joining;
	const addresses: string[] = [];
	const messages: string[] = [];
	page.on('request', (request) => addresses.push(request.url()));
	page.on('console', (message) => messages.push(message.text()));
	await page.goto('/settings/joining');
	await createOne(page);
	expect(tokens).toHaveLength(1);
	// Also not after Copy, which has the proof in its hands.
	await context.grantPermissions(['clipboard-write']);
	await copy(page).click();
	await expectSeen(copied(page));
	expect(hasOneOf(await keptText(page, context), tokens), 'kept with the proof open').toBe(false);

	// SvelteKit saves the state of a page when the person leaves it.
	await sidebar(page).getByRole('link', { name: 'History' }).click();
	await expect(page).toHaveURL('/history');
	expect(hasOneOf(await keptText(page, context), tokens), 'kept on another page').toBe(false);
	await page.goBack();
	await createOne(page);
	await done(page).click();
	await expect(rows(page)).toHaveCount(2);
	await page.reload();
	await expect(rows(page)).toHaveCount(2);
	expect(tokens).toHaveLength(2);
	expect(hasOneOf(await keptText(page, context), tokens), 'kept after a reload').toBe(false);
	expect(hasOneOf(addresses.join(' '), tokens), 'an address has a proof').toBe(false);
	expect(hasOneOf(messages.join(' '), tokens), 'the console has a proof').toBe(false);
});

test('at 320px the proof wraps, and nothing is cut off', async ({ page, server }) => {
	await page.setViewportSize({ width: 320, height: 640 });
	await page.goto('/settings/joining');
	await expectSeen(createProof(page));
	await createProof(page).click();
	const field = await endField(page).boundingBox();
	expect((field?.x ?? 0) + (field?.width ?? Infinity)).toBeLessThanOrEqual(320);
	await create(page).click();
	await expectSeen(codeBlock(page));
	expect(await isShown(page, server.joining.tokens[0] ?? ''), 'the proof is whole').toBe(true);
	// A proof has 99 signs and no space, so it needs more than one line.
	const [lines, isCutOff] = await codeBlock(page).evaluate((block) => {
		const range = document.createRange();
		range.selectNodeContents(block);
		const tops = [...range.getClientRects()].map((line) => Math.round(line.top));
		const isCutOff =
			block.scrollWidth > block.clientWidth || block.scrollHeight > block.clientHeight;
		return [new Set(tops).size, isCutOff];
	});
	expect(lines).toBeGreaterThanOrEqual(2);
	expect(isCutOff).toBe(false);
	const block = await codeBlock(page).boundingBox();
	expect(block?.x).toBeGreaterThanOrEqual(0);
	expect((block?.x ?? 0) + (block?.width ?? Infinity)).toBeLessThanOrEqual(320);
	for (const button of [copy(page), done(page)]) {
		await button.scrollIntoViewIfNeeded();
		await expectSeen(button);
	}
	const sentence = detail(page).getByText(SHOWN_NOW);
	await sentence.scrollIntoViewIfNeeded();
	await expectSeen(sentence);
	const [content, visible] = await page.evaluate(() => {
		const root = document.documentElement;
		return [root.scrollWidth, root.clientWidth];
	});
	expect(content).toBeLessThanOrEqual(visible ?? 0);
});
