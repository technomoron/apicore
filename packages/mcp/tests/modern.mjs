import assert from 'node:assert/strict';
import { test } from 'node:test';

import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { McpServer } from '@modelcontextprotocol/server';
import { ApiServer } from '@technomoron/apicore-server';

const { attachMcp } = await import('@technomoron/apicore-mcp');

const revision = '2026-07-28';
const info = { name: 'repository', version: '1' };
const accept = 'application/json, text/event-stream';

function post(url, method, params = {}, headers = {}) {
	return fetch(url, {
		method: 'POST',
		headers: {
			accept,
			'content-type': 'application/json',
			'mcp-protocol-version': revision,
			'mcp-method': method,
			...headers
		},
		body: JSON.stringify({
			jsonrpc: '2.0',
			id: 1,
			method,
			params: {
				_meta: {
					'io.modelcontextprotocol/protocolVersion': revision,
					'io.modelcontextprotocol/clientInfo': info,
					'io.modelcontextprotocol/clientCapabilities': {}
				},
				...params
			}
		})
	});
}

test(
	'modern callers share authorized application handles across connections and isolate repositories',
	{ timeout: 10000 },
	async (t) => {
		const api = new ApiServer();
		const clients = [];
		t.after(async () => {
			await Promise.allSettled(clients.map((client) => client.close()));
			await api.fastify.close();
		});
		const grants = new Map([
			['alice', new Set(['alpha', 'beta'])],
			['bob', new Set(['beta'])]
		]);
		const handles = new Map();
		const seen = [];
		let opened = 0,
			closed = 0;
		const endpoint = attachMcp(api, {
			endpoint: '/tools',
			auth: 'bearer',
			resource: 'https://api.example/tools',
			requiredScopes: ['read'],
			provider: {
				async verifyAccessToken(token) {
					if (!grants.has(token)) throw new Error('Invalid token');
					return {
						iss: 'https://issuer.example',
						sub: token,
						scope: 'read',
						client_id: 'desktop',
						exp: Math.floor(Date.now() / 1000) + 300
					};
				},
				resourceMetadata: () => ({})
			},
			sessions: {
				authorize({ claims, headers }) {
					const repo = headers['x-repository'];
					return grants.get(claims.sub).has(repo) ? repo : { status: 403 };
				}
			},
			createServer({ era, sessionId, headers, claims, onClose }) {
				assert.equal(era, 'modern');
				assert.equal(sessionId, undefined);
				opened++;
				onClose(() => {
					closed++;
				});
				const repo = headers['x-repository'];
				const server = new McpServer(info);
				server.registerTool('open', {}, async () => {
					const handle = String(handles.size + 1);
					handles.set(handle, { repo, owner: claims.sub, count: 0 });
					return { content: [{ type: 'text', text: handle }] };
				});
				server.registerTool('read', {}, async (ctx) => {
					const handle = handles.get(headers['x-handle']);
					if (!handle || handle.repo !== repo || handle.owner !== ctx.http.authInfo.extra.sub) {
						return { isError: true, content: [{ type: 'text', text: 'Access denied' }] };
					}
					await new Promise((resolve) => setImmediate(resolve));
					const caller = server.server.getClientVersion().name;
					const roots = !!server.server.getClientCapabilities().roots;
					return { content: [{ type: 'text', text: [repo, caller, roots, ++handle.count].join('/') }] };
				});
				return server;
			}
		});
		const url = new URL('/tools', await api.fastify.listen({ host: '127.0.0.1', port: 0 }));
		async function connect(name, user, repo, handle = '') {
			const client = new Client(
				{ name, version: '1' },
				{
					versionNegotiation: { mode: { pin: revision } },
					capabilities: name === 'parent' ? { roots: { listChanged: true } } : {}
				}
			);
			clients.push(client);
			const transport = new StreamableHTTPClientTransport(url, {
				requestInit: { headers: { authorization: 'Bearer ' + user, 'x-repository': repo, 'x-handle': handle } },
				fetch: async (input, init) => {
					seen.push(JSON.parse(init.body).method);
					const response = await fetch(input, init);
					assert.equal(response.headers.has('mcp-session-id'), false);
					return response;
				}
			});
			await client.connect(transport);
			assert.equal(client.getNegotiatedProtocolVersion(), revision);
			assert.ok(client.getServerCapabilities().tools);
			return async (tool) => (await client.callTool({ name: tool, arguments: {} })).content[0].text;
		}
		const open = await connect('parent', 'alice', 'alpha');
		const other = await connect('parent', 'alice', 'beta');
		const [alpha, beta] = await Promise.all([open('open'), other('open')]);
		const [parent, child, sibling, wrongRepo, wrongUser] = await Promise.all([
			connect('parent', 'alice', 'alpha', alpha),
			connect('child', 'alice', 'alpha', alpha),
			connect('child', 'alice', 'beta', beta),
			connect('child', 'alice', 'beta', alpha),
			connect('child', 'bob', 'beta', beta)
		]);
		const results = await Promise.all([
			parent('read'),
			child('read'),
			sibling('read'),
			wrongRepo('read'),
			wrongUser('read')
		]);
		assert.match(results[0], /^alpha\/parent\/true\/[12]$/);
		assert.match(results[1], /^alpha\/child\/false\/[12]$/);
		assert.equal(handles.get(alpha).count, 2);
		assert.deepEqual(results.slice(2), ['beta/child/false/1', 'Access denied', 'Access denied']);
		assert.equal(seen.filter((m) => m === 'server/discover').length, clients.length);
		assert.ok(!seen.includes('initialize'));
		grants.get('alice').delete('alpha');
		await assert.rejects(child('read'), { status: 403 });
		assert.equal(await sibling('read'), 'beta/child/false/2');
		grants.delete('alice');
		await assert.rejects(sibling('read'), { status: 401 });
		assert.equal(endpoint.sessionCount, 0);
		assert.equal(closed, opened);
	}
);

test('modern version and method validation on a stateless endpoint', async (t) => {
	const api = new ApiServer();
	t.after(() => api.fastify.close());
	attachMcp(api, {
		endpoint: '/mcp',
		auth: 'local',
		createServer() {
			const server = new McpServer(info);
			server.registerTool('hello', {}, async () => ({ content: [] }));
			return server;
		}
	});
	const url = new URL('/mcp', await api.fastify.listen({ host: '127.0.0.1', port: 0 }));
	const discovery = await post(url, 'server/discover');
	assert.equal(discovery.status, 200);
	assert.ok((await discovery.json()).result.supportedVersions.includes(revision));
	const direct = await post(url, 'tools/list', {}, { 'mcp-session-id': 'ignored' });
	assert.equal(direct.headers.has('mcp-session-id'), false);
	assert.equal((await direct.json()).result.tools[0].name, 'hello');
	for (const overrides of [{ 'mcp-method': 'ping' }, { 'mcp-protocol-version': '2025-11-25' }]) {
		const mismatch = await post(url, 'tools/list', {}, overrides);
		assert.equal(mismatch.status, 400);
		assert.equal((await mismatch.json()).error.code, -32020);
	}
	const malformed = await post(url, 'tools/list', { _meta: {} });
	assert.equal(malformed.status, 400);
	assert.equal((await malformed.json()).error.code, -32602);
});

test('modern calls bypass a full legacy pool and release resources at shutdown', { timeout: 5000 }, async (t) => {
	const api = new ApiServer();
	t.after(() => api.fastify.close());
	const started = Promise.withResolvers();
	let cancelled = false;
	let disposed = false;
	const endpoint = attachMcp(api, {
		endpoint: '/tools',
		auth: 'local',
		sessions: { maxSessions: 1, authorize: () => 'private-user' },
		createServer({ era, signal, onClose }) {
			const server = new McpServer(info);
			if (era === 'modern') {
				server.registerTool('wait', {}, async () => {
					onClose(() => {
						disposed = true;
					});
					started.resolve();
					await new Promise((resolve) => signal.addEventListener('abort', resolve, { once: true }));
					cancelled = true;
					return { content: [] };
				});
			}
			return server;
		}
	});
	const url = new URL('/tools', await api.fastify.listen({ host: '127.0.0.1', port: 0 }));
	const legacy = await fetch(url, {
		method: 'POST',
		headers: { accept, 'content-type': 'application/json' },
		body: JSON.stringify({
			jsonrpc: '2.0',
			id: 1,
			method: 'initialize',
			params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: info }
		})
	});
	await legacy.text();
	const id = legacy.headers.get('mcp-session-id');
	assert.ok(id);
	const headers = { 'mcp-session-id': id };
	const tools = await post(url, 'tools/list', {}, headers);
	assert.equal((await tools.json()).result.tools[0].name, 'wait');
	assert.equal(tools.headers.has('mcp-session-id'), false);
	assert.equal(endpoint.sessionCount, 1);
	const pending = assert.rejects(
		post(url, 'tools/call', { name: 'wait', arguments: {} }, { ...headers, 'mcp-name': 'wait' }),
		/fetch failed/
	);
	await started.promise;
	await endpoint.close();
	await pending;
	assert.equal(cancelled, true);
	assert.equal(disposed, true);
	assert.equal(endpoint.sessionCount, 0);
});
