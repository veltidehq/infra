// Tests that the pretend server of the browser tests, and the words of the History, agree with the contract.
import { expect, test } from 'vitest';
import { text } from '#lib/text.js';
import contract from '../../api/openapi.yaml?raw';
import { done, refusals } from './server-answers';

/**
 * The codes of each answer, as `POST /api/v1/sessions 401` with `sign_in_refused`.
 * ponytail: it knows only the layout of our file. When the layout changes, read the file with a YAML package.
 */
function readAnswers(): Map<string, string[]> {
	const codesIn = (words: string) => [...words.matchAll(/`([a-z_]+)`:/g)].map(([, code]) => code!);
	const [operations = '', components = ''] = contract.split('\ncomponents:\n');
	const shared = new Map(
		[...components.matchAll(/^ {4}(\w+):\n {6}description: (.*)$/gm)].map(
			([, name, words]) => [name!, codesIn(words!)] as const
		)
	);
	const answers = new Map<string, string[]>();
	let [path, method, status] = ['', '', ''];
	for (const line of operations.split('\n')) {
		path = /^ {2}(\/\S+):$/.exec(line)?.[1] ?? path;
		const nextMethod = /^ {4}(get|put|post|patch|delete):$/.exec(line)?.[1];
		// Without the empty status, a description before the first answer goes to the operation before.
		if (nextMethod) [method, status] = [nextMethod.toUpperCase(), ''];
		status = /^ {8}"(\d{3})":$/.exec(line)?.[1] ?? status;
		const [, key, value] = /^ {10}(\$ref|description): (.*)$/.exec(line) ?? [];
		if (!key || !value || !status) continue;
		const name = /responses\/(\w+)/.exec(value)?.[1];
		answers.set(`${method} ${path} ${status}`, name ? (shared.get(name) ?? []) : codesIn(value));
	}
	return answers;
}

const answers = readAnswers();

test('the contract has each operation of the pretend server, with the status of its success', () => {
	const successes = [...answers.keys()].filter((answer) => / 2\d\d$/.test(answer));
	const pretended = Object.entries(done).map(([operation, status]) => `${operation} ${status}`);
	expect(pretended.sort()).toEqual(successes.sort());
});

test('the contract has each refusal of the pretend server, with its status and its code', () => {
	for (const { status, code, from } of Object.values(refusals)) {
		for (const operation of from) {
			expect(answers.get(`${operation} ${status}`), `${operation} ${status}`).toContain(code);
		}
	}
});

test('the History has words for each code with which Infra can refuse a person', () => {
	const refused = [...answers].filter(([answer]) => / (401|403|429)$/.test(answer));
	// An answer without a code is one that this reader cannot read, and the last line would check nothing for it.
	for (const [answer, codes] of refused) expect(codes, answer).not.toEqual([]);
	const codes = new Set(refused.flatMap(([, codes]) => codes));
	expect([...codes]).toEqual(expect.arrayContaining(['sign_in_refused', 'forbidden']));
	for (const code of codes) expect(Object.keys(text.history.refusals)).toContain(code);
});

test('the History has words for each code with which the Agent port refuses a join', () => {
	const [, list = ''] = /^ {10}x-agent-port-codes: \[(.*)\]$/m.exec(contract) ?? [];
	const codes = list.split(', ');
	expect(codes).toContain('proof_unknown');
	for (const code of codes) expect(Object.keys(text.history.refusals)).toContain(code);
});
