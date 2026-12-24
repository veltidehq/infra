// BMAD loop extension: on a low disk the loop cleans and goes on; it stops only when the disk is still almost full.
import assert from 'node:assert/strict';
import { chmodSync, existsSync, readFileSync } from 'node:fs';
import { delimiter, join } from 'node:path';
import { test } from 'node:test';
import { EXT, NORMAL, project, stubCtx, stubPi, write } from './bmad-flow-stubs.mjs';

const { default: extension } = await import(`${EXT}/index.ts`);
const FLOW = '.pi/extensions/bmad-flow/flow.json';
const LOW = JSON.stringify({ cleanBelowGiB: 1e9, stopBelowGiB: 0 });
const FULL = JSON.stringify({ cleanBelowGiB: 1e9, stopBelowGiB: 1e9 });

/** A project with the loop loaded and a fake `mise` that records its arguments, runs `script` and exits. */
function start(t, script = '') {
	const root = project(t, { stories: { [NORMAL]: 'backlog' } });
	write(root, 'bin/mise', `#!/bin/sh\necho "$*" >>"${join(root, 'mise.log')}"\n${script}\n`);
	chmodSync(join(root, 'bin/mise'), 0o755);
	const [origin, path] = [process.cwd(), process.env.PATH];
	process.chdir(root);
	process.env.PATH = `${join(root, 'bin')}${delimiter}${path}`;
	t.after(() => {
		process.chdir(origin);
		process.env.PATH = path;
	});
	const pi = stubPi();
	extension(pi);
	const cleans = () => (existsSync(join(root, 'mise.log')) ? readFileSync(join(root, 'mise.log'), 'utf8').trim().split('\n') : []);
	const state = () => JSON.parse(readFileSync(join(root, '.pi/bmad/loop-state.json'), 'utf8'));
	return { root, pi, cleans, state };
}

test('a low disk during a stage is cleaned one time in each interval, and the stage goes on', async (t) => {
	const { root, pi, cleans, state } = start(t);
	const [kickoffs, notes, aborts] = [[], [], []];
	await pi.commands['bmad-loop']('', stubCtx('main', { nextFile: 's1', kickoffs }));
	await pi.handlers.input({ source: 'extension', text: kickoffs[0][0] }, stubCtx('s1'));
	write(root, 'target/debug/armoury', 'x');
	write(root, FLOW, LOW);
	const call = () => pi.handlers.tool_call({ toolName: 'bash' }, stubCtx('s1', { aborts, notes }));
	assert.deepEqual(await Promise.all([call(), call()]), [undefined, undefined]);
	assert.equal(await call(), undefined);
	assert.deepEqual([cleans(), aborts, state().active, existsSync(join(root, 'target/debug/armoury'))], [['run clean'], [], true, true]);
	assert.match(notes.at(-1)[1], /the loop goes on/);
});

test('an almost full disk during a stage aborts only the stage session, and no new stage starts', async (t) => {
	const { root, pi, cleans, state } = start(t);
	const [kickoffs, notes, aborts] = [[], [], []];
	await pi.commands['bmad-loop']('', stubCtx('main', { nextFile: 's1', kickoffs }));
	await pi.handlers.input({ source: 'extension', text: kickoffs[0][0] }, stubCtx('s1'));
	assert.equal(await pi.handlers.tool_call({ toolName: 'bash' }, stubCtx('s1')), undefined);
	assert.deepEqual(cleans(), [], 'enough space: no clean');

	write(root, FLOW, FULL);
	assert.equal(await pi.handlers.tool_call({ toolName: 'bash' }, stubCtx('main', { aborts })), undefined, 'other sessions continue');
	const blocked = await pi.handlers.tool_call({ toolName: 'bash' }, stubCtx('s1', { aborts, notes }));
	assert.equal(blocked.block, true);
	assert.deepEqual([aborts, state().active, cleans()], [['s1'], false, ['run clean']]);
	assert.match(notes.at(-1)[1], /only .* GiB free after `mise run clean`, without the debug build, and the loop needs/);

	await pi.commands['bmad-loop']('', stubCtx('main', { nextFile: 's2', kickoffs, notes }));
	assert.deepEqual([kickoffs.length, state().active, cleans().length], [1, false, 2]);
});

test('a clean that fails does not hide the low disk', async (t) => {
	const { root, pi } = start(t, 'exit 1');
	const [kickoffs, notes] = [[], []];
	write(root, FLOW, FULL);
	await pi.commands['bmad-loop']('', stubCtx('main', { nextFile: 's1', kickoffs, notes }));
	assert.equal(kickoffs.length, 0);
	assert.match(notes.at(-1)[1], /`mise run clean` failed/);
});

test('the loop deletes the debug build before it stops, and goes on when that frees enough space', async (t) => {
	const { lowDisk } = await import(`${EXT}/disk.ts`);
	const { root, cleans } = start(t);
	write(root, 'target/debug/armoury', 'x');
	// The floor drops when the build is gone, as if that freed the space.
	const config = { cleanBelowGiB: 1e9, get stopBelowGiB() { return existsSync(join(root, 'target/debug')) ? 1e9 : 0; } };
	assert.equal(await lowDisk(stubCtx('s1'), root, config), undefined);
	assert.deepEqual(cleans(), ['run clean']);
});
