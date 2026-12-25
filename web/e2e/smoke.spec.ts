// End-to-end tests of a deployment: the real server, database and interface together.
import { expect, test } from '@playwright/test';

test('the server is ready, with its database', async ({ request }) => {
	const answer = await request.get('/readyz');
	expect(answer.status()).toBe(200);
});

test('a person without a session sees a working page and gets no data', async ({ page }) => {
	const failures: string[] = [];
	page.on('pageerror', (error) => failures.push(error.message));

	await page.goto('/');

	await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
	await expect(page.getByRole('navigation')).toHaveCount(0);
	expect(failures).toEqual([]);
	expect((await page.request.get('/api/v1/sessions/current')).status()).toBe(401);
});
