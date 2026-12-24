// BMAD loop models: each stage gets its model, a skill started by hand gets the review model, and a failed request falls back.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { EXT, NORMAL, RISKY, FABLE, OPUS, project, spec, stubCtx, stubPi } from './bmad-flow-stubs.mjs';

const { DEFAULT_PRESETS } = await import(`${EXT}/policy.ts`);
const { default: extension } = await import(`${EXT}/index.ts`);

test('the review and TestArch stages use the review model; the other stages use the work model', () => {
	assert.deepEqual(
		Object.fromEntries(Object.entries(DEFAULT_PRESETS).map(([stage, preset]) => [stage, preset.model])),
		{
			plan: 'anthropic/claude-opus-5-6',
			atdd: 'anthropic/claude-fable-5-2',
			build: 'anthropic/claude-opus-5-6',
			review: 'anthropic/claude-fable-5-2',
			'test-review': 'anthropic/claude-fable-5-2',
			close: 'anthropic/claude-opus-5-6',
			trace: 'anthropic/claude-fable-5-2',
		},
	);
	// Only the review model has a fallback: the work model.
	const fallbacks = Object.values(DEFAULT_PRESETS).map((preset) => [preset.model, preset.fallback]);
	for (const [model, fallback] of fallbacks) assert.equal(fallback, model.endsWith('fable-5-2') ? 'anthropic/claude-opus-5-6' : undefined);
});

test('a review or TestArch skill that the user starts by hand gets the review model; other skills do not', async (t) => {
	const root = project(t, { stories: { [NORMAL]: 'backlog' } });
	const origin = process.cwd();
	process.chdir(root);
	t.after(() => process.chdir(origin));
	for (const [text, models] of [
		['/skill:bmad-review the retro diff', ['anthropic/claude-fable-5-2']],
		['/skill:bmad-testarch-atdd spec.md', ['anthropic/claude-fable-5-2']],
		['/skill:bmad-testarch-trace epic 1', ['anthropic/claude-fable-5-2']],
		['/skill:bmad-reviewer spec.md', []],
		['/skill:bmad-build spec.md', []],
	]) {
		const pi = stubPi();
		extension(pi);
		await pi.handlers.input({ source: 'interactive', text }, stubCtx('main'));
		assert.deepEqual(pi.models, models, text);
	}
});

test('a Code Review that the user starts by hand gets the review model, and a missing model is a warning', async (t) => {
	const root = project(t, { stories: { [NORMAL]: 'backlog' } });
	const origin = process.cwd();
	process.chdir(root);
	t.after(() => process.chdir(origin));
	const pi = stubPi();
	extension(pi);

	await pi.handlers.input({ source: 'interactive', text: 'please review this' }, stubCtx('main'));
	assert.deepEqual(pi.models, []);
	await pi.handlers.input({ source: 'interactive', text: '/skill:bmad-code-review spec.md' }, stubCtx('main'));
	assert.deepEqual(pi.models, ['anthropic/claude-fable-5-2']);

	const notes = [];
	await pi.handlers.input({ source: 'interactive', text: '/skill:bmad-code-review spec.md' }, stubCtx('main', { available: [OPUS], notes }));
	assert.deepEqual(pi.models, ['anthropic/claude-fable-5-2'], 'no second model change');
	assert.deepEqual(notes.map(([level]) => level), ['warning']);
	assert.match(notes[0][1], /claude-fable-5-2 is not available/);
});

test('a failed request in a review stage switches the stage to the fallback model one time', async (t) => {
	const root = project(t, { stories: { [RISKY]: 'review' }, specs: { [RISKY]: { status: 'done' } }, atdd: [RISKY], flow: { unattended: true } });
	const state = () => JSON.parse(readFileSync(join(root, '.pi/bmad/loop-state.json'), 'utf8'));
	const origin = process.cwd();
	process.chdir(root);
	t.after(() => process.chdir(origin));
	const pi = stubPi();
	extension(pi);
	const kickoffs = [];
	const failed = { messages: [{ role: 'user' }, { role: 'assistant', stopReason: 'error', errorMessage: '429 rate_limit_error' }] };
	await pi.commands['bmad-loop']('', stubCtx('main', { nextFile: 'stage-1', kickoffs }));
	await pi.handlers.input({ source: 'extension', text: kickoffs[0][0] }, stubCtx('stage-1'));

	// Pi's retries failed on the review model: the stage continues on the work model; no continue message is counted.
	await pi.handlers.agent_end(failed, stubCtx('stage-1', { model: FABLE }));
	await pi.handlers.agent_settled({}, stubCtx('stage-1', { model: FABLE }));
	assert.deepEqual([pi.models, state().fallbackModel, state().nudges], [['anthropic/claude-fable-5-2', 'anthropic/claude-opus-5-6'], 'anthropic/claude-opus-5-6', 0]);
	assert.match(pi.sent[0][0], /claude-fable-5-2 failed \(429 rate_limit_error\)\. .*switched this stage to anthropic\/claude-opus-5-6/);

	// The fallback model fails too: no second switch; the usual continue message follows.
	await pi.handlers.agent_end(failed, stubCtx('stage-1', { model: OPUS }));
	await pi.handlers.agent_settled({}, stubCtx('stage-1', { model: OPUS }));
	assert.deepEqual([pi.models.length, state().nudges], [2, 1]);
	assert.match(pi.sent[1][0], /take the recommended option now/);

	// The next stage starts on its own model again.
	spec(root, RISKY, { status: 'done', code_review: 'passed' });
	await pi.handlers.agent_end({ messages: [{ role: 'assistant', stopReason: 'stop' }] }, stubCtx('stage-1', { model: OPUS }));
	await pi.handlers.agent_settled({}, stubCtx('stage-1', { model: OPUS }));
	await pi.commands['bmad-loop']('', stubCtx('stage-1', { model: OPUS, nextFile: 'stage-2', kickoffs }));
	await pi.handlers.input({ source: 'extension', text: kickoffs[1][0] }, stubCtx('stage-2', { model: OPUS }));
	assert.deepEqual([pi.models.at(-1), state().stage, state().fallbackModel], ['anthropic/claude-fable-5-2', 'test-review', undefined]);
});
