// The standing approval: an unattended stage approves only the plan of its own story, and never as Daniel.
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { basename } from 'node:path';
import { test } from 'node:test';
import { EXT, NORMAL, project, stubCtx, stubPi, write } from './bmad-flow-stubs.mjs';

const { default: extension } = await import(`${EXT}/index.ts`);
const TOOL = 'mcp__portfolio__ask_daniel';
const asked = (kind) => ({ toolName: TOOL, input: { kind }, content: [{ type: 'text', text: '{}' }], isError: false });

async function stage(t, unattended) {
	const root = project(t, { stories: { [NORMAL]: 'backlog' }, flow: { unattended } });
	const server = { answers: [], down: false };
	const slug = basename(root);
	const open = [
		{ id: 1, project: slug, story: '1.5', kind: 'approval' },
		{ id: 2, project: slug, story: '1.5', kind: 'blocker' },
		{ id: 3, project: slug, story: '1.3', kind: 'approval' },
		{ id: 4, project: 'other', story: '1.5', kind: 'approval' },
	];
	const http = createServer(async (request, response) => {
		let body = '';
		for await (const chunk of request) body += chunk;
		response.setHeader('connection', 'close');
		if (server.down) return response.writeHead(503).end('down');
		if (request.method === 'POST') server.answers.push([request.url, request.headers['x-actor'], JSON.parse(body).answer]);
		response.end(JSON.stringify(request.method === 'POST' ? {} : open));
	});
	await new Promise((done) => http.listen(0, '127.0.0.1', done));
	t.after(() => http.close());
	write(root, '.pi/mcp.json', JSON.stringify({ mcpServers: { portfolio: { url: `http://127.0.0.1:${http.address().port}/mcp` } } }));
	const origin = process.cwd();
	process.chdir(root);
	t.after(() => process.chdir(origin));
	const pi = stubPi();
	extension(pi);
	const kickoffs = [];
	await pi.commands['bmad-loop']('', stubCtx('main', { nextFile: 'stage-1', kickoffs }));
	await pi.handlers.input({ source: 'extension', text: kickoffs[0][0] }, stubCtx('stage-1'));
	return { pi, server };
}

test('an unattended stage approves the plan of its own story under the name of the loop', async (t) => {
	const { pi, server } = await stage(t, true);
	const result = await pi.handlers.tool_result(asked('approval'), stubCtx('stage-1'));
	assert.deepEqual(server.answers, [['/api/requests/1/answer', 'bmad-loop', 'approve']]);
	assert.match(result.content.at(-1).text, /approved the plan \(request 1\)/);
});

test('a question is refused, a blocker passes, and other sessions approve nothing', async (t) => {
	const { pi, server } = await stage(t, true);
	assert.equal((await pi.handlers.tool_call(asked('question'), stubCtx('stage-1')))?.block, true);
	assert.equal(await pi.handlers.tool_call(asked('blocker'), stubCtx('stage-1')), undefined);
	assert.equal(await pi.handlers.tool_result(asked('blocker'), stubCtx('stage-1')), undefined);
	assert.equal(await pi.handlers.tool_result(asked('approval'), stubCtx('other')), undefined);
	assert.deepEqual(server.answers, []);
});

test('an approval that fails is tried again when the turn ends', async (t) => {
	const { pi, server } = await stage(t, true);
	server.down = true;
	assert.match((await pi.handlers.tool_result(asked('approval'), stubCtx('stage-1'))).content.at(-1).text, /could not approve the plan: .*503/);
	server.down = false;
	await pi.handlers.agent_settled({}, stubCtx('stage-1'));
	assert.equal(server.answers.length, 1);
	assert.match(pi.sent.at(-1)[0], /approved the plan \(request 1\).*Do not wait/);
});

test('an attended loop leaves the plan to Daniel', async (t) => {
	const { pi, server } = await stage(t, false);
	assert.equal(await pi.handlers.tool_result(asked('approval'), stubCtx('stage-1')), undefined);
	assert.deepEqual(server.answers, []);
});
