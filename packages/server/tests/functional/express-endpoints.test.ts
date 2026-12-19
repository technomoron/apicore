import request from 'supertest';
import { describe, it, expect, vi } from 'vitest';

import { ApiError } from '../../src/apicore-server';
import { createServer, signToken, TestServer } from '../helpers/test-server';

import type { ExpressApiRequest, _ApiReply } from '../../src/apicore-server';

type Next = (error?: unknown) => void;

describe.each(['global', 'path'])('%s Express middleware', (mount) => {
	// Exercise the same gate as a global hook and as part of a path stack.
	async function run(gate: (req: ExpressApiRequest, res: _ApiReply, next: Next) => unknown) {
		const server = new TestServer();
		const endpoint = vi.fn((_req: ExpressApiRequest, res: _ApiReply) => res.json({ ok: true }));
		if (mount === 'global') {
			server.useExpress(gate);
			server.useExpress('/protected', endpoint);
		} else {
			server.useExpress('/protected', gate, endpoint);
		}
		const response = await server.fastify.inject({ url: '/protected' });
		return { response, endpoint };
	}

	it('waits for delayed next before dispatching', async () => {
		const ready = vi.fn();
		const { response, endpoint } = await run((_req, _res, next) => {
			setImmediate(() => {
				ready();
				next();
			});
		});
		expect(ready).toHaveBeenCalledBefore(endpoint);
		expect(response.statusCode).toBe(200);
		expect(endpoint).toHaveBeenCalledOnce();
	});

	it('stops dispatch on a delayed next(error)', async () => {
		const { response, endpoint } = await run((_req, _res, next) => {
			setImmediate(() => next(new ApiError({ code: 403, message: 'Denied' })));
		});
		expect(response.statusCode).toBe(403);
		expect(response.json().message).toBe('Denied');
		expect(endpoint).not.toHaveBeenCalled();
	});

	it('stops dispatch when middleware sends a delayed response without next', async () => {
		const { response, endpoint } = await run((_req, res) => {
			setImmediate(() => res.status(401).send('Sign in'));
		});
		expect(response.statusCode).toBe(401);
		expect(response.body).toBe('Sign in');
		expect(endpoint).not.toHaveBeenCalled();
	});

	it('waits for callbacks even when the handler returns an already resolved promise', async () => {
		const { response, endpoint } = await run(async (_req, _res, next) => {
			setImmediate(() => next(new ApiError({ code: 403, message: 'Denied' })));
		});
		expect(response.statusCode).toBe(403);
		expect(endpoint).not.toHaveBeenCalled();
	});

	it('propagates a rejected callback handler promise without dispatching', async () => {
		const { response, endpoint } = await run(async (_req, _res, next) => {
			void next;
			throw new ApiError({ code: 403, message: 'Denied' });
		});
		expect(response.statusCode).toBe(403);
		expect(endpoint).not.toHaveBeenCalled();
	});

	it('continues after a promise-only handler resolves', async () => {
		const { response, endpoint } = await run(async () => {});
		expect(response.statusCode).toBe(200);
		expect(endpoint).toHaveBeenCalledOnce();
	});
});

describe('Custom Express endpoints', () => {
	it('waits for a delayed error handler before passing the error to the global handler', async () => {
		const server = new TestServer();
		server.useExpress(
			'/protected',
			(_req: ExpressApiRequest, _res: _ApiReply, next: Next) => next(new Error('Denied')),
			(error: unknown, _req: ExpressApiRequest, _res: _ApiReply, next: Next) => {
				setImmediate(() => next(new ApiError({ code: 403, message: (error as Error).message })));
			}
		);
		server.useExpress(server.expressErrorHandler());
		const response = await server.fastify.inject({ url: '/protected' });
		expect(response.statusCode).toBe(403);
		expect(response.json().message).toBe('Denied');
	});

	it('lets a global error handler send a delayed response', async () => {
		const server = new TestServer();
		server.useExpress((_req: ExpressApiRequest, _res: _ApiReply, next: Next) => next(new Error('Denied')));
		server.useExpress((error: unknown, _req: ExpressApiRequest, res: _ApiReply, next: Next) => {
			setImmediate(() => res.status(403).send((error as Error).message));
			void next;
		});
		server.useExpress('/protected', (_req, res) => res.send('Unexpected'));
		const response = await server.fastify.inject({ url: '/protected' });
		expect(response.statusCode).toBe(403);
		expect(response.body).toBe('Denied');
	});

	it('supports PATCH routes registered via ApiModule', async () => {
		const server = createServer();
		const response = await request(server.app).patch('/api/example/patchable').send({ x: 1 });
		expect(response.status).toBe(200);
		expect(response.body).toEqual({
			success: true,
			code: 200,
			message: 'Success',
			data: { patched: true, body: { x: 1 } },
			errors: {}
		});
	});

	it('mounts custom endpoints under apiBasePath without being intercepted by the API 404 handler', async () => {
		const server = createServer();

		server.useExpress('/api/custom/ping', (_req, res) => {
			res.status(200).json({ ok: true });
		});

		const response = await request(server.app).get('/api/custom/ping');
		expect(response.status).toBe(200);
		expect(response.body).toEqual({ ok: true });
	});

	it('supports optional authentication via expressAuth', async () => {
		const server = createServer();

		server.useExpress(
			'/api/custom/optional',
			server.expressAuth({ type: 'maybe', req: 'any' }),
			(req: ExpressApiRequest, res: _ApiReply) => {
				const tokenData = req.apiReq?.tokenData ?? null;
				res.status(200).json({
					authenticated: Boolean(tokenData),
					uid: tokenData?.uid ?? null
				});
			}
		);

		const anon = await request(server.app).get('/api/custom/optional');
		expect(anon.status).toBe(200);
		expect(anon.body).toEqual({ authenticated: false, uid: null });

		const token = signToken(server, { uid: 'user-1', role: 'any' });
		const authed = await request(server.app).get('/api/custom/optional').set('Authorization', `Bearer ${token}`);
		expect(authed.status).toBe(200);
		expect(authed.body).toEqual({ authenticated: true, uid: 'user-1' });
	});

	it('enforces required auth and formats errors via expressErrorHandler', async () => {
		const server = createServer();

		server.useExpress(
			'/api/custom/secure',
			server.expressAuth({ type: 'yes', req: 'any' }),
			(req: ExpressApiRequest, res: _ApiReply) => {
				res.status(200).json({
					uid: req.apiReq?.tokenData?.uid ?? null
				});
			}
		);
		server.useExpress(server.expressErrorHandler());

		const denied = await request(server.app).get('/api/custom/secure');
		expect(denied.status).toBe(401);
		expect(denied.body).toEqual({
			success: false,
			code: 401,
			message: 'Authorization token is required (Bearer/cookie)',
			data: null,
			errors: {}
		});

		const token = signToken(server, { uid: 'user-1', role: 'any' });
		const allowed = await request(server.app).get('/api/custom/secure').set('Authorization', `Bearer ${token}`);
		expect(allowed.status).toBe(200);
		expect(allowed.body).toEqual({ uid: 'user-1' });
	});

	it('enforces authorization classes for custom endpoints', async () => {
		const server = createServer();

		server.useExpress(
			'/api/custom/admin',
			server.expressAuth({ type: 'yes', req: 'admin' }),
			(req: ExpressApiRequest, res: _ApiReply) => {
				res.status(200).json({
					role: req.apiReq?.tokenData?.role ?? null
				});
			}
		);
		server.useExpress(server.expressErrorHandler());

		const userToken = signToken(server, { uid: 'user-1', role: 'any' });
		const denied = await request(server.app).get('/api/custom/admin').set('Authorization', `Bearer ${userToken}`);
		expect(denied.status).toBe(403);
		expect(denied.body).toEqual({
			success: false,
			code: 403,
			message: 'Forbidden',
			data: null,
			errors: {}
		});

		const adminToken = signToken(server, { uid: 'admin-1', role: 'admin' });
		const allowed = await request(server.app).get('/api/custom/admin').set('Authorization', `Bearer ${adminToken}`);
		expect(allowed.status).toBe(200);
		expect(allowed.body).toEqual({ role: 'admin' });
	});

	it('supports API key authentication for custom endpoints', async () => {
		const server = createServer();

		server.useExpress(
			'/api/custom/apikey',
			server.expressAuth({ type: 'apikey', req: 'any' }),
			(req: ExpressApiRequest, res: _ApiReply) => {
				res.status(200).json({
					uid: req.apiReq?.tokenData?.uid ?? null,
					token: req.apiReq?.token ?? null
				});
			}
		);
		server.useExpress(server.expressErrorHandler());

		const missing = await request(server.app).get('/api/custom/apikey');
		expect(missing.status).toBe(401);
		expect(missing.body.message).toBe('Authorization header is missing or invalid');

		const allowed = await request(server.app).get('/api/custom/apikey').set('Authorization', 'Bearer key-123');
		expect(allowed.status).toBe(200);
		expect(allowed.body).toEqual({ uid: 'api-user', token: 'key-123' });
	});
});

// Check locals across separate hooks and across requests.
it('shares Express locals between global hooks and the mounted handler only within one request', async () => {
	const server = new TestServer();
	server.useExpress((req: ExpressApiRequest, res: _ApiReply, next: Next) => {
		if (req.headers['x-marker']) res.locals.marker = req.headers['x-marker'];
		next();
	});
	server.useExpress((_req: ExpressApiRequest, res: _ApiReply, next: Next) => {
		res.locals.copy = res.locals.marker;
		next();
	});
	server.useExpress('/locals', (_req: ExpressApiRequest, res: _ApiReply) =>
		res.json({ marker: res.locals.marker, copy: res.locals.copy })
	);
	const first = await server.fastify.inject({ url: '/locals', headers: { 'x-marker': 'one' } });
	expect(first.json()).toEqual({ marker: 'one', copy: 'one' });
	expect((await server.fastify.inject({ url: '/locals' })).json()).toEqual({});
});
