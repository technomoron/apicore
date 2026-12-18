import assert from 'node:assert/strict';
import { request } from 'node:http';
import { createRequire } from 'node:module';
import { test } from 'node:test';

import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { ApiServer } from '@technomoron/apicore-server';

const { attachMcp } = await import('@technomoron/apicore-mcp');

test('independent tool and request cleanup on failure and disconnect', { timeout: 10000 }, async () => {
	const require = createRequire(import.meta.url);
	assert.equal(typeof require('@technomoron/apicore-mcp').attachMcp, 'function');
	const api = new ApiServer({ authApi: false, origins: [], devMode: false });
	const client = new Client({ name: 'test', version: '1' });
	const started = Promise.withResolvers();
	const disposed = Promise.withResolvers();
	let opened = 0,
		closed = 0;
	attachMcp(api, {
		endpoint: '/hello',
		auth: 'local',
		createServer({ headers, signal, onClose }) {
			opened++;
			onClose(() => {
				closed++;
				if (signal.aborted) disposed.resolve();
			});
			if (headers['x-test-fail']) throw new Error('setup failed');
			const server = new McpServer({ name: 'hello', version: '1' });
			server.registerTool('hello', {}, async () => ({ content: [{ type: 'text', text: 'hello' }] }));
			server.registerTool('fail', {}, async () => {
				throw new Error('failed');
			});
			server.registerTool('wait', {}, async () => {
				started.resolve();
				await new Promise((resolve) => signal.addEventListener('abort', resolve, { once: true }));
				return { content: [] };
			});
			return server;
		}
	});
	try {
		const url = new URL('/hello', await api.fastify.listen({ host: '127.0.0.1', port: 0 }));
		await client.connect(new StreamableHTTPClientTransport(url));
		assert.deepEqual((await client.listTools()).tools.map((t) => t.name).sort(), ['fail', 'hello', 'wait']);
		assert.equal((await client.callTool({ name: 'fail', arguments: {} })).isError, true);
		const headers = { 'content-type': 'application/json', accept: 'application/json, text/event-stream' };
		const failed = await fetch(url, { method: 'POST', headers: { ...headers, 'x-test-fail': '1' }, body: '{}' });
		assert.equal(failed.status, 500);
		// Close a dedicated TCP socket while its tool is pending.
		const pending = request(url, { method: 'POST', headers, agent: false });
		const ended = new Promise((resolve, reject) => {
			pending.on('error', (error) => (error.code === 'ECONNRESET' ? resolve() : reject(error)));
			pending.on('response', () => reject(new Error('Unexpected response before disconnect')));
		});
		pending.end(
			JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'wait', arguments: {} } })
		);
		await started.promise;
		pending.destroy();
		await ended;
		await disposed.promise;
		assert.equal((await client.callTool({ name: 'hello', arguments: {} })).content[0].text, 'hello');
	} finally {
		await client.close();
		await api.fastify.close();
	}
	assert.equal(closed, opened);
});
