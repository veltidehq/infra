// ESLint rules for TypeScript and Svelte. Prettier does the format.
import js from '@eslint/js';
import { defineConfig } from 'eslint/config';
import svelte from 'eslint-plugin-svelte';
import globals from 'globals';
import ts from 'typescript-eslint';

// CodeQL does not read .svelte files, so ESLint refuses the ways to run or show a text as code.
const HTML_SINKS = ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'srcdoc', 'setHTMLUnsafe'];
const message = 'Show text as text: this runs or shows a value as code.';
const noCodeFromText = {
	'no-eval': 'error',
	'no-implied-eval': 'error',
	'no-new-func': 'error',
	'no-script-url': 'error',
	'svelte/no-at-html-tags': 'error',
	'no-restricted-properties': [
		'error',
		...HTML_SINKS.map((property) => ({ property, message })),
		...['write', 'writeln'].map((property) => ({ object: 'document', property, message })),
		{ property: 'createContextualFragment', message }
	],
	'no-restricted-syntax': [
		'error',
		{ selector: 'SvelteLiteral[value=/^\\s*(?:javascript|vbscript):/i]', message },
		{ selector: `SvelteAttribute[key.name=/^(?:${HTML_SINKS.join('|')})$/i]`, message },
		{
			selector: `SvelteDirective[kind="Binding"][key.name.name=/^(?:${HTML_SINKS.join('|')})$/]`,
			message
		}
	]
};

export default defineConfig(
	{
		ignores: [
			'.svelte-kit/',
			'build/',
			'test-results/',
			'playwright-report/',
			'src/lib/api/generated/'
		]
	},
	js.configs.recommended,
	ts.configs.recommended,
	svelte.configs.recommended,
	{ files: ['src/**/*.{js,ts,svelte}'], rules: noCodeFromText },
	{ languageOptions: { globals: globals.browser } },
	{
		files: ['**/*.svelte', '**/*.svelte.ts'],
		languageOptions: { parserOptions: { parser: ts.parser } }
	}
);
