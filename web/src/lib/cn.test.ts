// Test that each type size of the theme is known to `cn`.
import { expect, test } from 'vitest';
import css from '../app.css?raw';
import { cn } from './cn.js';

const typeSizes = [...css.matchAll(/^\t--text-([a-z0-9-]+): \d+px;/gm)].map((match) => match[1]);

test('each type size of the theme stays beside a colour', () => {
	expect(typeSizes).toContain('button-label');
	for (const name of typeSizes) {
		expect(cn(`text-${name}`, 'text-ink')).toBe(`text-${name} text-ink`);
	}
});
