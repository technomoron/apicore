import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { ApiServer, MemAuthStore, OAuthAuthorizationServer } from '@technomoron/apicore-server';

const { attachMcp } = await import('@technomoron/apicore-mcp');

const identity = { name: 'counter', version: '1' };
const init = {
	jsonrpc: '2.0',
	id: 1,
	method: 'initialize',
	params: { protocolVersion: '2025-11-25', clientInfo: identity, capabilities: {} }
};
const accept = 'application/json, text/event-stream';

function request(url, method, sessionId, body, token, extra = {}) {
	return fetch(url, {
		method,
		headers: {
			accept,
			...(body ? { 'content-type': 'application/json' } : {}),
			...(sessionId ? { 'mcp-session-id': sessionId } : {}),
			...(token ? { authorization: 'Bearer ' + token } : {}),
			...extra
		},
		body: body ? JSON.stringify(body) : undefined
	});
}

test(
	'stateful clients retain independent counters and reauthenticate through ApiCore after refresh',
	{ timeout: 15000 },
	async (t) => {
		const store = new MemAuthStore({ bcryptRounds: 10, passkeys: false });
		await store.initialise();
		const api = new ApiServer({ authApi: false, origins: [], devMode: false }).authStorage(store);
		const clients = [];
		t.after(async () => {
			await Promise.allSettled(clients.map((c) => c.close()));
			await api.fastify.close();
			await store.close();
		});
		const issuer = 'https://auth.example/oauth',
			resource = 'https://api.example/tools',
			redirect_uri = 'http://127.0.0.1:8123/callback';
		const client_id = 'desktop';
		await store.oauthStore.createClient({
			clientId: client_id,
			redirectUris: [redirect_uri],
			scope: ['read', 'write']
		});
		let userId;
		const provider = new OAuthAuthorizationServer(api, {
			issuer,
			resources: [resource],
			scopes: ['read', 'write'],
			accessSecret: randomBytes(48).toString('hex'),
			refreshSecret: randomBytes(48).toString('hex'),
			authorize: () => ({ userId })
		}).register();
		const closed = [];
		const endpoint = attachMcp(api, {
			endpoint: '/tools',
			auth: 'bearer',
			resource,
			provider,
			requiredScopes: ['read'],
			sessions: {
				maxSessions: 2,
				revalidateMs: 100,
				authorize: ({ headers }) => headers['x-project'] ?? 'default'
			},
			createServer({ sessionId, claims, onClose, signal }) {
				const server = new McpServer(identity);
				let count = 0;
				onClose(() => {
					assert.equal(signal.aborted, true);
					closed.push(sessionId);
				});
				server.registerTool('increment', {}, async (extra) => {
					assert.equal(extra.authInfo.extra.sub, claims.sub);
					return { content: [{ type: 'text', text: String(++count) }] };
				});
				return server;
			}
		});
		const base = await api.fastify.listen({ host: '127.0.0.1', port: 0 });
		const url = new URL('/tools', base);
		async function exchange(fields) {
			const res = await fetch(base + '/oauth/token', {
				method: 'POST',
				body: new URLSearchParams({ client_id, resource, ...fields })
			});
			assert.equal(res.status, 200, await res.clone().text());
			return res.json();
		}
		async function login(login, scope) {
			const user = await store.userStore.createUser({
				login,
				email: login + '@example.com',
				password: 'example'
			});
			userId = store.getUserId(user);
			const code_verifier = randomBytes(48).toString('base64url');
			const params = new URLSearchParams({
				client_id,
				resource,
				redirect_uri,
				response_type: 'code',
				scope,
				code_challenge_method: 'S256',
				code_challenge: createHash('sha256').update(code_verifier).digest('base64url'),
				state: 'test'
			});
			const result = await fetch(base + '/oauth/authorize?' + params, { redirect: 'manual' });
			assert.equal(result.status, 302);
			return exchange({
				grant_type: 'authorization_code',
				code: new URL(result.headers.get('location')).searchParams.get('code'),
				redirect_uri,
				code_verifier
			});
		}
		const a = await login('alice', 'read write'),
			b = await login('bob', 'read');
		async function connect(tokens, project = 'default') {
			const client = new Client(identity);
			clients.push(client);
			const transport = new StreamableHTTPClientTransport(url, {
				fetch: (url, init) => {
					const headers = new Headers(init.headers);
					headers.set('authorization', 'Bearer ' + tokens.access_token);
					headers.set('x-project', project);
					return fetch(url, { ...init, headers });
				}
			});
			await client.connect(transport);
			return {
				transport,
				increment: async () => {
					const result = await client.callTool({ name: 'increment', arguments: {} });
					assert.ok(!result.isError, result.content[0].text);
					return result.content[0].text;
				}
			};
		}
		const [alice, bob] = await Promise.all([connect(a), connect(b)]);
		const id = alice.transport.sessionId;
		assert.ok(id);
		assert.notEqual(id, bob.transport.sessionId);
		assert.deepEqual(await Promise.all([alice.increment(), bob.increment()]), ['1', '1']);
		assert.equal(endpoint.sessionCount, 2);
		assert.equal((await request(url, 'POST', null, init, b.access_token)).status, 503);
		for (const method of ['GET', 'POST', 'DELETE']) {
			assert.equal((await request(url, method, id, undefined, b.access_token)).status, 404);
			assert.equal((await request(url, method, id, undefined)).status, 401);
		}
		assert.equal((await request(url, 'GET', id, undefined, a.access_token, { 'x-project': 'other' })).status, 404);
		await bob.transport.terminateSession();
		assert.equal(endpoint.sessionCount, 1);
		// A host may multiplex several callers over one client or open another connection with the same token.
		const otherProject = await connect(a, 'other');
		assert.notEqual(otherProject.transport.sessionId, id);
		const shared = await Promise.all([alice.increment(), alice.increment(), otherProject.increment()]);
		assert.deepEqual(shared.slice(0, 2).sort(), ['2', '3']);
		assert.equal(shared[2], '1');
		await otherProject.transport.terminateSession();
		const nextBob = await connect(b);
		assert.equal(await nextBob.increment(), '1');
		const old = a.access_token;
		Object.assign(a, await exchange({ grant_type: 'refresh_token', refresh_token: a.refresh_token }));
		assert.equal((await request(url, 'GET', id, undefined, old)).status, 401);
		assert.equal(await alice.increment(), '4');
		assert.equal(alice.transport.sessionId, id);
		const restricted = await exchange({
			grant_type: 'refresh_token',
			refresh_token: a.refresh_token,
			scope: 'read'
		});
		assert.equal((await request(url, 'DELETE', id, undefined, restricted.access_token)).status, 404);
		await endpoint.closeSession(id);
		assert.equal((await request(url, 'GET', id, undefined, restricted.access_token)).status, 404);
		assert.equal(closed.at(-1), id);
		assert.equal(await nextBob.increment(), '2');
		await api.deleteToken({ accessToken: b.access_token });
		assert.equal(
			(await request(url, 'DELETE', nextBob.transport.sessionId, undefined, b.access_token)).status,
			401
		);
		await endpoint.closeSession(nextBob.transport.sessionId);
		assert.equal(endpoint.sessionCount, 0);
		assert.equal(closed.length, 4);
	}
);

test('GET notifications, expiry, explicit termination and listener shutdown', { timeout: 10000 }, async (t) => {
	const api = new ApiServer({ authApi: false, origins: [], devMode: false });
	t.after(() => api.fastify.close());
	let closed = 0,
		server;
	const endpoint = attachMcp(api, {
		endpoint: '/mcp',
		auth: 'local',
		sessions: { idleTimeoutMs: 350, authorize: () => 'private-user' },
		createServer({ onClose }) {
			server = new McpServer(identity);
			server.registerTool('hello', {}, async () => ({ content: [] }));
			onClose(() => {
				closed++;
			});
			return server;
		}
	});
	const url = new URL('/mcp', await api.fastify.listen({ host: '127.0.0.1', port: 0 }));
	assert.equal((await request(url, 'POST', null, { jsonrpc: '2.0', method: 'ping', id: 2 })).status, 400);
	assert.equal((await request(url, 'GET', 'unknown')).status, 404);
	async function open() {
		const res = await request(url, 'POST', null, init);
		assert.equal(res.status, 200);
		assert.match(await res.text(), /serverInfo/);
		return res.headers.get('mcp-session-id');
	}
	const id = await open();
	const stream = await request(url, 'GET', id);
	assert.equal(stream.status, 200);
	await server.server.sendToolListChanged();
	const reader = stream.body.getReader();
	assert.match(new TextDecoder().decode((await reader.read()).value), /notifications\/tools\/list_changed/);
	await reader.cancel();
	await delay(500);
	assert.equal((await request(url, 'DELETE', id)).status, 404);
	assert.equal(closed, 1);
	const second = await open();
	assert.equal((await request(url, 'DELETE', second)).status, 200);
	assert.equal(closed, 2);
	const third = await open();
	const live = await request(url, 'GET', third);
	await api.fastify.close();
	await live.text();
	assert.equal(endpoint.sessionCount, 0);
	assert.equal(closed, 3);
});

test('application authorization applies to open streams and every subsequent request', { timeout: 5000 }, async (t) => {
	const api = new ApiServer({ authApi: false, origins: [], devMode: false });
	t.after(() => api.fastify.close());
	let authorized = true;
	const control = attachMcp(api, {
		endpoint: '/tools',
		auth: 'local',
		sessions: {
			maxSessionsPerOwner: 1,
			revalidateMs: 50,
			authorize: () => (authorized ? 'trusted-user' : { status: 403, error: 'denied' })
		},
		createServer: () => new McpServer(identity)
	});
	const url = new URL('/tools', await api.fastify.listen({ host: '127.0.0.1', port: 0 }));
	const res = await request(url, 'POST', null, init);
	await res.text();
	const id = res.headers.get('mcp-session-id');
	assert.equal((await request(url, 'POST', null, init)).status, 503);
	const stream = await request(url, 'GET', id);
	assert.equal(stream.status, 200);
	authorized = false;
	await assert.rejects(stream.text());
	assert.equal((await request(url, 'DELETE', id)).status, 403);
	await control.close();
	assert.equal(control.sessionCount, 0);
});
