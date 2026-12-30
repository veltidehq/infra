// The WCAG rules, the Tab order and the focus ring, for the browser tests of each page.
import { AxeBuilder } from '@axe-core/playwright';
import type { Page } from '@playwright/test';
import { expect } from './built-interface';

export const windows = [
	{ name: 'wide', width: 1440, height: 900 },
	{ name: 'rail', width: 1279, height: 900 },
	{ name: 'one column', width: 1023, height: 900 },
	{ name: '320px', width: 320, height: 640 }
];

export const useTheme = (page: Page, theme: string) =>
	page.addInitScript((value) => localStorage.setItem('infra-theme', value), theme);

export async function expectNoFailure(page: Page, state: string) {
	const { violations, incomplete, passes } = await new AxeBuilder({ page })
		.withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'])
		.analyze();
	expect(violations, state).toEqual([]);
	expect(incomplete, `${state}: rules that axe could not decide`).toEqual([]);
	const passed = passes.map((rule) => rule.id);
	expect(passed).toEqual(expect.arrayContaining(['color-contrast', 'target-size']));
}

/** The names in Tab order. Each stop must have a visible ring and a target of 24px or more. */
export async function tabThrough(page: Page): Promise<string[]> {
	const names: string[] = [];
	for (let step = 0; step < 20; step += 1) {
		await page.keyboard.press('Tab');
		const focus = await describeFocus(page);
		if (!focus) return names;
		expect(focus.contrast, `focus ring of ${focus.name}`).toBeGreaterThanOrEqual(3);
		expect(focus.size, `target size of ${focus.name}`).toBeGreaterThanOrEqual(24);
		names.push(focus.name);
	}
	throw new Error(`the Tab key does not leave the page: ${names.join(', ')}`);
}

/** The focused element, and the contrast of its ring with the colour that the ring is on. */
export async function describeFocus(page: Page) {
	return page.evaluate(() => {
		const focused = document.activeElement;
		if (!(focused instanceof HTMLElement) || focused === document.body) return undefined;
		const style = getComputedStyle(focused);
		const isInside = parseFloat(style.outlineOffset) < 0;
		let behind = isInside ? focused : focused.parentElement;
		const isClear = (element: Element) =>
			getComputedStyle(element).backgroundColor === 'rgba(0, 0, 0, 0)';
		while (behind && isClear(behind)) behind = behind.parentElement;

		const canvas = new OffscreenCanvas(1, 1).getContext('2d', { willReadFrequently: true });
		if (!canvas) throw new Error('no canvas');
		const luminance = (colour: string) => {
			canvas.fillStyle = colour;
			canvas.fillRect(0, 0, 1, 1);
			const [red = 0, green = 0, blue = 0] = [...canvas.getImageData(0, 0, 1, 1).data].map(
				(value) => {
					const part = value / 255;
					return part <= 0.04045 ? part / 12.92 : ((part + 0.055) / 1.055) ** 2.4;
				}
			);
			return 0.2126 * red + 0.7152 * green + 0.0722 * blue;
		};
		const ring = luminance(style.outlineColor);
		const under = luminance(getComputedStyle(behind ?? document.body).backgroundColor);
		const box = focused.getBoundingClientRect();
		const isDrawn =
			style.outlineStyle !== 'none' &&
			parseFloat(style.outlineWidth) >= 2 &&
			box.width > 1 &&
			box.left >= 0 &&
			box.right <= innerWidth &&
			box.bottom > 0 &&
			box.top < innerHeight;
		const isField = focused instanceof HTMLInputElement || focused instanceof HTMLSelectElement;
		const label = isField ? focused.labels?.[0] : undefined;
		const name = ((label ?? focused).textContent ?? '').replace(/\s+/g, ' ').trim();
		const contrast = (Math.max(ring, under) + 0.05) / (Math.min(ring, under) + 0.05);
		return { name, contrast: isDrawn ? contrast : 0, size: Math.min(box.width, box.height) };
	});
}
