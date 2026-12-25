// Run: node --test platform/shared/.pi/extensions/tests/readiness-enforce.test.mjs
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';
import extension from '../readiness-enforce.ts';

const cwd = mkdtempSync(join(tmpdir(), 'readiness-'));
after(() => rmSync(cwd, { recursive: true }));

const handlers = {};
extension({ on: (name, handler) => (handlers[name] = handler) });

test('refuses a write to a path in the rules, and permits another path', () => {
	mkdirSync(join(cwd, '.pi'));
	writeFileSync(join(cwd, '.pi/readiness.rules.json'), JSON.stringify({ rules: [{ id: 'R1', pattern: '(^|/)utils/', reason: 'Name it.' }] }));
	const call = (toolName, input) => handlers.tool_call({ toolName, input }, { cwd });
	assert.match(call('write', { path: 'server/utils/a.rs' }).reason, /^Readiness rule R1: server\/utils\/a\.rs is refused/);
	assert.equal(call('apply_patch', { changes: [{ path: 'b.rs' }, { path: 'utils/a.rs' }] }).block, true);
	assert.equal(call('write', { path: 'server/scan/a.rs' }), undefined);
});

test('warns after a write that leaves a source file above 300 lines', () => {
	for (const [name, lines] of [['big.rs', 301], ['huge.ts', 501], ['small.rs', 300], ['notes.md', 900]]) writeFileSync(join(cwd, name), 'x\n'.repeat(lines));
	const result = (toolName, path, isError = false) => handlers.tool_result({ toolName, input: { path }, isError, content: [{ type: 'text', text: 'ok' }] }, { cwd });
	const warned = result('write', 'big.rs');
	assert.equal(warned.content[0].text, 'ok');
	assert.match(warned.content[1].text, /^File size: big\.rs has 301 lines\. The gate refuses more than 500\./);
	assert.match(result('edit', 'huge.ts').content[1].text, /501 lines\. The gate refuses it/);
	assert.equal(result('write', 'small.rs'), undefined);
	assert.equal(result('write', 'notes.md'), undefined);
	assert.equal(result('write', 'big.rs', true), undefined);
	assert.equal(result('read', 'big.rs'), undefined);
});
