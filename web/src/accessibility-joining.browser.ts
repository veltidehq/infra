// Browser tests: WCAG rules on each state of the panel Joining, in both themes.
import { expectNoFailure, tabThrough, useTheme, windows } from './accessibility';
import { administrator, answers, countLimeButtons, expect, test } from './built-interface';
import { daysFromNow, joinProof, useServerClock } from './join-proofs';

for (const theme of ['light', 'dark']) {
	for (const { name, ...size } of windows) {
		test(`WCAG 2.2 AA: the states of Joining, ${theme}, ${name}`, async ({
			page,
			context,
			server
		}) => {
			await page.setViewportSize(size);
			await useTheme(page, theme);
			await useServerClock(page);
			await context.grantPermissions(['clipboard-write']);
			const panel = page.locator('main');
			const field = panel.locator('input[type="datetime-local"]');
			const expectState = async (state: string, limeButtons: number) => {
				await expectNoFailure(page, state);
				expect(await countLimeButtons(page), state).toBe(limeButtons);
				const width = await page.evaluate(() => document.documentElement.scrollWidth);
				expect(width, state).toBe(size.width);
			};
			// With a key, because a button below the mouse has another colour.
			const press = async (name: string | RegExp) => {
				await panel.getByRole('button', { name }).first().focus();
				await page.keyboard.press('Enter');
			};
			server.joining.all = [
				joinProof(daysFromNow(2), daysFromNow(-5), 3),
				joinProof(daysFromNow(-3), daysFromNow(-10))
			];
			await page.goto('/settings/joining');
			await expect(panel.getByRole('listitem')).toHaveCount(2);
			await expectState('the list', 1);
			await press(/^Withdraw/);
			await expect(panel.getByText(/^No new Machine can join with this proof\./)).toBeFocused();
			await expectState('a confirmation', 0);
			// Nothing comes after Confirm, because the lime button is not there now.
			expect(await tabThrough(page)).toEqual(['Cancel', 'Confirm']);
			await press('Cancel');

			await press('Create a proof to join');
			await expect(field).toBeVisible();
			await expectState('the form', 1);
			await field.fill('');
			await press('Create');
			await expect(field).toHaveAttribute('aria-invalid', 'true');
			await expectState('a wrong end date', 1);
			await field.fill('2026-03-20T10:00');
			server.joining.createAnswer = answers.databaseDown;
			await press('Create');
			await expect(panel.getByRole('alert')).toBeVisible();
			await expect(page.locator('[aria-busy=true]')).toHaveCount(0);
			await expectState('a lost answer to Create', 1);
			server.joining.createAnswer = undefined;
			await press('Create');
			await expect(panel.locator('pre, code').first()).toBeVisible();
			await expectState('the new proof', 1);
			await press('Copy');
			await expect(panel.getByRole('button', { name: 'Copied' })).toBeVisible();
			await expectState('a copied proof', 1);
			await page.evaluate(() => {
				const refuse = () => Promise.reject(new DOMException('refused', 'NotAllowedError'));
				Object.defineProperty(Clipboard.prototype, 'writeText', { value: refuse });
			});
			await press('Copied');
			await expect(panel.getByText('Select the proof and copy it.')).toBeVisible();
			await expectState('a failed Copy', 1);
			await press('Done');

			server.session = { ...administrator, is_recent: false };
			await press('Create a proof to join');
			await expect(panel.getByLabel('Password')).toBeVisible();
			await expectState('an old sign-in', 1);
			server.session = { ...administrator };
			server.joining.withdrawAnswer = answers.databaseDown;
			await page.goto('/settings/joining');
			await press(/^Withdraw/);
			await press('Confirm');
			await expect(panel.getByRole('alert')).toBeVisible();
			await expectState('a withdrawal that failed', 0);
			server.joining.listAnswer = answers.databaseDown;
			await page.goto('/settings/joining');
			await expect(panel.getByRole('button', { name: 'Try again' })).toBeVisible();
			await expectState('no useful answer', 1);
		});
	}
}
