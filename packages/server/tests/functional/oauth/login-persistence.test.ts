import { createHash } from 'node:crypto';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';

import { describe, expect, it } from 'vitest';

import { ApiServer } from '../../../src/apicore-server.js';
import { MemAuthStore } from '../../../src/auth-api/mem-auth-store.js';
import { OAuthAuthorizationServer } from '../../../src/oauth/authorization-server.js';
import { OAuthPasswordLogin } from '../../../src/oauth/password-login.js';
import { verifyTotp } from '../../../src/oauth/totp.js';
import { JsonTokenStore } from '../../../src/token/json.js';

describe('OAuth login and persistent sessions', () => {
	it('verifies RFC 6238 codes and rejects replay', () => {
		const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
		expect(verifyTotp(secret, '94287082', { time: 59000, digits: 8, window: 0 })).toBe(1);
		expect(verifyTotp(secret, '94287082', { time: 59000, digits: 8, after: 1 })).toBeNull();
		expect(verifyTotp(secret, '00000000', { time: 59000, digits: 8 })).toBeNull();
	});
	it('persists independent sessions and revocation across store restarts', async () => {
		const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'oauth-sessions-'));
		try {
			const file = path.join(directory, 'sessions.json');
			const store = new JsonTokenStore(file);
			for (const id of ['a', 'b'])
				await store.save({
					userId: 'user',
					clientId: 'client',
					accessToken: 'access-' + id,
					refreshToken: 'refresh-' + id,
					expires: new Date(Date.now() + 60000)
				});
			const restarted = new JsonTokenStore(file);
			expect(await restarted.list('user')).toHaveLength(2);
			await restarted.delete({ refreshToken: 'refresh-a' });
			expect(await store.get({ refreshToken: 'refresh-a' })).toBeNull();
			expect(await store.get({ refreshToken: 'refresh-b' })).not.toBeNull();
			if (process.platform !== 'win32') expect(fs.statSync(file).mode & 0o777).toBe(0o600);
		} finally {
			fs.rmSync(directory, { recursive: true, force: true });
		}
	});
	it('limits pending forms per client and counts an IPv6 /64 as one client', async () => {
		const storage = new MemAuthStore({ bcryptRounds: 4, passkeys: false });
		await storage.oauthStore.createClient({
			clientId: 'desktop',
			redirectUris: ['http://127.0.0.1:8123/callback'],
			scope: ['read']
		});
		const api = new ApiServer({ authApi: false, trustProxy: 1 }).authStorage(storage);
		const login = new OAuthPasswordLogin(api, {
			issuer: 'https://auth.example/oauth',
			maxPending: 10,
			maxPendingPerClient: 2,
			allow: () => true
		}).register();
		new OAuthAuthorizationServer(api, {
			issuer: 'https://auth.example/oauth',
			resources: ['https://mcp.example/mcp'],
			scopes: ['read'],
			accessSecret: 'access'.repeat(8),
			refreshSecret: 'refresh'.repeat(8),
			authorize: login.authorize
		}).register();
		try {
			const url =
				'/oauth/authorize?' +
				new URLSearchParams({
					client_id: 'desktop',
					redirect_uri: 'http://127.0.0.1:8123/callback',
					response_type: 'code',
					resource: 'https://mcp.example/mcp',
					scope: 'read',
					code_challenge: createHash('sha256').update('a'.repeat(43)).digest('base64url'),
					code_challenge_method: 'S256'
				});
			const start = async (ip: string, port?: number) => {
				const headers = port ? { forwarded: `for="[${ip}]:${port}"` } : { 'x-forwarded-for': ip };
				const form = await api.fastify.inject({ url, headers });
				expect(form.statusCode).toBe(200);
				return form;
			};
			// A wrong password returns 401 while the form is pending and 403 once it was replaced.
			const submit = (form: Awaited<ReturnType<typeof start>>) =>
				api.fastify.inject({
					method: 'POST',
					url: '/oauth/login',
					headers: {
						cookie: (form.headers['set-cookie'] as string).split(';')[0],
						'content-type': 'application/x-www-form-urlencoded',
						origin: 'https://auth.example'
					},
					payload: new URLSearchParams({
						request: /name="request" value="([^"]+)"/.exec(form.body)![1],
						csrf: /name="csrf" value="([^"]+)"/.exec(form.body)![1],
						login: 'nobody',
						password: 'wrong'
					}).toString()
				});
			const first = await start('2001:db8::1', 51000);
			const second = await start('2001:DB8:0:0:ffff::2', 51001);
			const third = await start('2001:db8:0:0:1:2:3.4.5.6');
			const neighbour = await start('2001:db8:0:1::1');
			expect((await submit(first)).statusCode).toBe(403);
			for (const form of [second, third, neighbour]) expect((await submit(form)).statusCode).toBe(401);
		} finally {
			await api.fastify.close();
			await storage.close();
		}
	});
	it('requires CSRF, password, second factor and consent before issuing an authorization code', async () => {
		const storage = new MemAuthStore({ bcryptRounds: 4, passkeys: false });
		await storage.userStore.createUser({ login: 'sally', email: 'sally@example.com', password: 'secret' });
		await storage.oauthStore.createClient({
			clientId: 'desktop',
			redirectUris: ['http://127.0.0.1:8123/callback'],
			scope: ['read']
		});
		const api = new ApiServer({ authApi: false, trustProxy: 1 }).authStorage(storage);
		const login = new OAuthPasswordLogin(api, {
			issuer: 'https://auth.example/oauth',
			maxPending: 2,
			allow: () => true,
			verifySecondFactor: (_user, code) => code === '123456'
		}).register();
		new OAuthAuthorizationServer(api, {
			issuer: 'https://auth.example/oauth',
			resources: ['https://mcp.example/mcp'],
			scopes: ['read'],
			accessSecret: 'access'.repeat(8),
			refreshSecret: 'refresh'.repeat(8),
			authorize: login.authorize
		}).register();
		try {
			const verifier = 'a'.repeat(43);
			const url =
				'/oauth/authorize?' +
				new URLSearchParams({
					client_id: 'desktop',
					redirect_uri: 'http://127.0.0.1:8123/callback',
					response_type: 'code',
					resource: 'https://mcp.example/mcp',
					scope: 'read',
					code_challenge: createHash('sha256').update(verifier).digest('base64url'),
					code_challenge_method: 'S256'
				});
			// One proxy client cannot reserve all pending forms and block a second client.
			const start = (ip: string) => api.fastify.inject({ url, headers: { 'x-forwarded-for': ip } });
			expect((await start('192.0.2.1')).statusCode).toBe(200);
			expect((await start('192.0.2.1')).statusCode).toBe(200);
			// At capacity, a client replaces its own oldest form.
			expect((await start('192.0.2.1')).statusCode).toBe(200);
			const form = await start('192.0.2.2');
			expect(form.statusCode).toBe(200);
			// Further attempts from the first address must leave the second form valid.
			expect((await start('192.0.2.1')).statusCode).toBe(200);
			expect((await start('192.0.2.1')).statusCode).toBe(200);
			expect(form.body).toContain('Username');
			expect(form.body).not.toContain('name="code"');
			expect(form.body).toContain('name="viewport"');
			const cookie = (form.headers['set-cookie'] as string).split(';')[0];
			const request = /name="request" value="([^"]+)"/.exec(form.body)![1];
			let csrf = /name="csrf" value="([^"]+)"/.exec(form.body)![1];
			const submit = (changes = {}) =>
				api.fastify.inject({
					method: 'POST',
					url: '/oauth/login',
					headers: {
						cookie,
						'content-type': 'application/x-www-form-urlencoded',
						origin: 'https://auth.example'
					},
					payload: new URLSearchParams({
						request,
						csrf,
						login: 'sally',
						password: 'secret',
						code: '123456',
						...changes
					}).toString()
				});
			expect((await submit({ csrf: 'wrong' })).statusCode).toBe(403);
			expect((await submit({ password: 'wrong' })).statusCode).toBe(401);
			const challenge = await submit();
			expect(challenge.statusCode).toBe(200);
			expect(challenge.body).toContain('name="code"');
			expect(challenge.body).not.toContain('name="password"');
			expect(challenge.body).not.toContain('name="login"');
			expect(challenge.headers['set-cookie']).toBeUndefined();
			expect((await submit()).statusCode).toBe(403);
			csrf = /name="csrf" value="([^"]+)"/.exec(challenge.body)![1];
			expect((await submit({ code: 'wrong', login: '', password: '' })).statusCode).toBe(401);
			const accepted = await submit({ login: '', password: '' });
			expect(accepted.statusCode).toBe(302);
			const cookies = accepted.headers['set-cookie'] as string[];
			const approval = cookies.find((value) => value.includes('_approved='))!.split(';')[0];
			const authorized = await api.fastify.inject({ url, headers: { cookie: approval } });
			expect(authorized.statusCode).toBe(302);
			expect(new URL(authorized.headers.location!).searchParams.get('code')).toBeTruthy();
			expect((await api.fastify.inject({ url, headers: { cookie: approval } })).statusCode).toBe(200);
		} finally {
			await api.fastify.close();
			await storage.close();
		}
	});
});

// Check that only trusted hops can separate login attempt counters.
it.each([1, false])('respects trustProxy=%s for OAuth login limits', async (trustProxy) => {
	const api = new ApiServer({ authApi: false, trustProxy });
	new OAuthPasswordLogin(api, { issuer: 'https://auth.example/oauth', allow: () => true }).register();
	// Simulate a proxy appending the client address after an untrusted prefix.
	const attempt = (client: string) =>
		api.fastify.inject({
			method: 'POST',
			url: '/oauth/login',
			remoteAddress: '192.0.2.1',
			headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-forwarded-for': client },
			payload: 'request=invalid'
		});
	try {
		for (let i = 1; i <= 20; i++) {
			expect((await attempt('198.51.100.' + i + ', 203.0.113.1')).statusCode).toBe(403);
		}
		expect((await attempt('203.0.113.1')).statusCode).toBe(429);
		expect((await attempt('203.0.113.2')).statusCode).toBe(trustProxy ? 403 : 429);
	} finally {
		await api.fastify.close();
	}
});

// Check that a full attempt map still serves new clients and keeps limiting known ones.
it('keeps OAuth login open to new clients when the attempt map is full', async () => {
	const api = new ApiServer({ authApi: false, trustProxy: 1 });
	const login = new OAuthPasswordLogin(api, { issuer: 'https://auth.example/oauth', allow: () => true });
	login.register();
	const rates = (login as unknown as { rates: Map<string, { expires: number; count: number }> }).rates;
	for (let i = 0; i < 10000; i++) rates.set('filler-' + i, { expires: Date.now() + 300000, count: 1 });
	const attempt = (client: string) =>
		api.fastify.inject({
			method: 'POST',
			url: '/oauth/login',
			headers: { 'content-type': 'application/x-www-form-urlencoded', 'x-forwarded-for': client },
			payload: 'request=invalid'
		});
	try {
		expect((await attempt('203.0.113.1')).statusCode).toBe(403);
		expect(rates.size).toBe(10000);
		expect(rates.has('filler-0')).toBe(false);
		for (let i = 2; i <= 20; i++) await attempt('203.0.113.1');
		expect((await attempt('203.0.113.1')).statusCode).toBe(429);
	} finally {
		await api.fastify.close();
	}
});
