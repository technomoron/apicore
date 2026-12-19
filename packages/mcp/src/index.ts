import { NodeStreamableHTTPServerTransport, toWebRequest, toNodeHandler } from '@modelcontextprotocol/node';
import { createMcpHandler, isInitializeRequest, isLegacyRequest } from '@modelcontextprotocol/server';

import { Sessions } from './sessions.js';

import type { McpEndpoint, SessionOptions } from './sessions.js';
import type { AuthInfo, McpServer } from '@modelcontextprotocol/server';
import type { ApiServer, OAuthAccessToken, OAuthAuthorizationServer } from '@technomoron/apicore-server';
import type { IncomingHttpHeaders, ServerResponse } from 'node:http';

export type { McpEndpoint, SessionOptions } from './sessions.js';

export interface McpRequest {
	/** Modern calls use one SDK server per exchange, even on a session-enabled endpoint. */
	era: 'legacy' | 'modern';
	headers: IncomingHttpHeaders;
	sessionId?: string;
	signal: AbortSignal;
	/** Register disposal immediately after acquiring a resource. */
	onClose(cleanup: () => void | Promise<void>): void;
}

export interface AuthenticatedMcpRequest extends McpRequest {
	claims: OAuthAccessToken;
	scopes: string[];
}

export interface McpRejection {
	status: number;
	error?: string;
}
export type McpFactoryResult = McpServer | McpRejection;
type Decision = string | McpRejection;
type Policy<T> = (request: T) => Decision | Promise<Decision>;
type Principal = Pick<AuthenticatedMcpRequest, 'headers' | 'claims' | 'scopes'>;

export type McpRouteOptions = {
	endpoint: string;
	/** Leave GET to an existing application route, such as a console. */
	preserveGet?: boolean;
} & (
	| {
			auth: 'local';
			sessions?: SessionOptions & { authorize: Policy<{ headers: IncomingHttpHeaders }> };
			createServer(request: McpRequest): McpFactoryResult;
	  }
	| {
			auth: 'bearer';
			resource: string;
			provider: Pick<OAuthAuthorizationServer, 'verifyAccessToken' | 'resourceMetadata'>;
			requiredScopes: string[];
			sessions?: SessionOptions & { authorize?: Policy<Principal> };
			createServer(request: AuthenticatedMcpRequest): McpFactoryResult;
	  }
);

interface Access {
	owner: string;
	auth?: AuthInfo;
	create(context: McpRequest): McpFactoryResult;
}

async function authenticate(options: McpRouteOptions, headers: IncomingHttpHeaders): Promise<Access | McpRejection> {
	if (options.auth === 'local') {
		const owner = options.sessions ? await options.sessions.authorize({ headers }) : 'local';
		if (typeof owner !== 'string') return owner;
		if (!owner) return { status: 403, error: 'Access denied' };
		return { owner, create: options.createServer };
	}
	const resource = new URL(options.resource);
	if (headers.origin && headers.origin !== resource.origin) return { status: 403, error: 'Invalid origin' };
	const invalid = { status: 401, error: 'invalid_token' };
	if (!headers.authorization?.startsWith('Bearer ')) return invalid;
	const token = headers.authorization.slice(7);
	let claims: OAuthAccessToken;
	try {
		claims = await options.provider.verifyAccessToken(token, options.resource, options.requiredScopes);
	} catch {
		return invalid;
	}
	const scopes = claims.scope.split(' ').filter(Boolean);
	const authorize = options.sessions?.authorize;
	const partition = authorize ? await authorize({ headers, claims, scopes }) : '';
	if (typeof partition !== 'string') return partition ?? { status: 403, error: 'Access denied' };
	return {
		owner: JSON.stringify([
			claims.iss,
			claims.sub,
			claims.client_id,
			options.resource,
			[...scopes].sort(),
			partition
		]),
		auth: {
			token,
			clientId: claims.client_id,
			scopes,
			expiresAt: claims.exp,
			resource,
			extra: { sub: claims.sub }
		},
		create: (context) => options.createServer({ ...context, claims, scopes })
	};
}

// An open SSE response can outlive the access token used to open it.
function watchStream(
	raw: ServerResponse,
	access: Access,
	interval: number,
	check: () => Promise<Access | McpRejection>
) {
	let timer: NodeJS.Timeout;
	const expireAt = access.auth?.expiresAt;
	// Expiry must still end the stream if a policy lookup hangs.
	const expiry =
		expireAt !== undefined && expireAt * 1000 - Date.now() <= 2147483647
			? setTimeout(() => raw.destroy(), Math.max(0, expireAt * 1000 - Date.now())).unref()
			: undefined;
	const schedule = () => {
		if (raw.destroyed || raw.writableEnded) return;
		timer = setTimeout(async () => {
			try {
				const next = await check();
				if ('owner' in next && next.owner === access.owner) {
					schedule();
					return;
				}
			} catch {
				/* Fail closed on policy or store errors. */
			}
			raw.destroy();
		}, interval).unref();
	};
	raw.once('close', () => {
		clearTimeout(timer);
		clearTimeout(expiry);
	});
	schedule();
}

/** Attach Streamable HTTP. Sessions apply only to handshake-based clients. */
export function attachMcp(api: ApiServer, options: McpRouteOptions): McpEndpoint {
	const { endpoint } = options;
	const metadataPath = '/.well-known/oauth-protected-resource' + (endpoint === '/' ? '' : endpoint);
	const pool = new Sessions(options.sessions ?? {}, (error) => api.fastify.log.error(error));
	api.fastify.addHook('preClose', async () => pool.close());
	if (options.auth === 'bearer') {
		api.fastify.get(metadataPath, async () => options.provider.resourceMetadata(options.resource));
	}
	api.fastify.route({
		method: options.preserveGet ? ['POST', 'DELETE'] : ['POST', 'GET', 'DELETE'],
		url: endpoint,
		handler: async (request, reply) => {
			const { headers, method, body } = request;
			if (!options.sessions && method !== 'POST') return reply.code(405).send();
			const access = await authenticate(options, headers);
			if (reply.raw.destroyed) return;
			if ('status' in access) {
				if (access.status === 401 && options.auth === 'bearer') {
					reply.header(
						'WWW-Authenticate',
						'Bearer resource_metadata="' + new URL(options.resource).origin + metadataPath + '"'
					);
				}
				return reply.code(access.status).send(access.error ? { error: access.error } : undefined);
			}
			if (access.auth) Object.assign(request.raw, { auth: access.auth });
			// Stop waiting on a handler when its connection disappears.
			const serve = async (send: () => Promise<void>, controller?: AbortController) => {
				const disconnected = new Promise<void>((resolve) => {
					reply.raw.once('close', () => {
						if (!reply.raw.writableFinished) controller?.abort();
						resolve();
					});
				});
				reply.hijack();
				try {
					await Promise.race([send(), disconnected]);
				} catch (error) {
					reply.raw.destroy();
					throw error;
				}
			};
			// Classify the envelope before consulting the legacy session pool, including malformed modern calls.
			const modern = method === 'POST' && !(await isLegacyRequest(await toWebRequest(request.raw, body), body));
			if (reply.raw.destroyed) return;
			if (pool.stopped) return reply.code(503).send();
			const stateful = options.sessions && !modern;
			const id = headers['mcp-session-id'];
			const fail = (status: number, message: string) =>
				reply.code(status).send({ jsonrpc: '2.0', id: null, error: { code: -32000, message } });
			if (stateful) {
				if (id !== undefined) {
					const existing = typeof id === 'string' && pool.find(id, access.owner);
					if (!existing) return fail(404, 'Session not found');
					if (method === 'POST') existing.touch();
					if (method !== 'DELETE')
						watchStream(reply.raw, access, pool.settings.revalidateMs, () =>
							authenticate(options, headers)
						);
					await serve(() => existing.transport.handleRequest(request.raw, reply.raw, body));
					return;
				}
				if (method !== 'POST' || !isInitializeRequest(body)) return fail(400, 'Mcp-Session-Id required');
			}
			const session = stateful ? pool.open(access.owner) : undefined;
			if (stateful && !session) return fail(503, 'Session capacity reached');
			const resources = session?.resources ?? new AsyncDisposableStack();
			const controller = session?.controller ?? new AbortController();
			if (modern) pool.trackExchange(reply.raw, resources);
			let keep = false;
			try {
				const server = access.create({
					era: modern ? 'modern' : 'legacy',
					headers,
					sessionId: session?.id,
					signal: controller.signal,
					onClose: (cleanup) => resources.defer(cleanup)
				});
				if ('status' in server)
					return reply.code(server.status).send(server.error ? { error: server.error } : undefined);
				// The SDK may reject a malformed exchange before attaching a transport.
				if (!session) resources.defer(() => server.close());
				if (modern) {
					// Isolate the SDK event bus and request capabilities from every other principal.
					const handler = createMcpHandler(() => server, { legacy: 'reject' });
					resources.defer(() => handler.close());
					if (options.sessions || access.auth)
						watchStream(reply.raw, access, pool.settings.revalidateMs, () =>
							authenticate(options, headers)
						);
					const send = toNodeHandler(handler);
					await serve(() => send(request.raw, reply.raw, body), controller);
				} else if (session) {
					await session.connect(server);
					if (reply.raw.destroyed || controller.signal.aborted) return;
					await serve(() => session.transport.handleRequest(request.raw, reply.raw, body), controller);
					keep = session.ready && !controller.signal.aborted && reply.raw.statusCode < 300;
				} else {
					const transport = new NodeStreamableHTTPServerTransport({
						sessionIdGenerator: undefined,
						enableJsonResponse: true
					});
					try {
						await server.connect(transport);
					} catch (error) {
						await transport.close();
						throw error;
					}
					if (!reply.raw.destroyed)
						await serve(() => transport.handleRequest(request.raw, reply.raw, body), controller);
				}
			} finally {
				if (!session) await resources.disposeAsync();
				else if (!keep) await session.close();
			}
		}
	});
	return pool;
}
