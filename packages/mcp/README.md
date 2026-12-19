# @technomoron/apicore-mcp

Attach stateless or stateful Streamable HTTP tools to an existing ApiCore listener. Requires Node 24 or later.
The application supplies one copy of each peer, `@technomoron/apicore-server@^1.2.1` and
`@modelcontextprotocol/server@^2.6.0`. ApiCore Server has no dependency on MCP.

```sh
pnpm add @technomoron/apicore-server @technomoron/apicore-mcp @modelcontextprotocol/server@^2.6.0
```

## Protocol versions

Use the same endpoint and tool factory for both versions. When upgrading from 0.1.0, import
`McpServer` from `@modelcontextprotocol/server` and read the current token from `ctx.http?.authInfo`.

- [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/basic/lifecycle) clients
  can call `server/discover` or send a tool request directly. Each POST carries the protocol
  version, client identity and capabilities. The factory receives `era: 'modern'` once per
  request. Replies use JSON or request-scoped SSE. No session ID is issued or required.
- Older clients receive `era: 'legacy'` in the factory and use `initialize`. Enable `sessions`
  for persistent state and GET notifications. These limits apply only to legacy sessions.

A v2 TypeScript client can opt into discovery with `versionNegotiation: { mode: 'auto' }`.
Inside a tool, use `server.server.getClientCapabilities()` for the current caller's capabilities.

Keep shared application handles outside the request factory. A parent and child may use the
same handle on separate connections. Verify the caller's current access to the repository
and the handle's owner and repository on every call. The handle alone grants no permission.
When configured, `sessions.authorize` runs for both protocol versions. Its partition binds
legacy sessions. The application controls resource access for each tool.

## Stateless private service

`auth: 'local'` delegates access control to the caller. Use a private socket or a protected listener.
The following example assumes the parent directory is accessible only to the service user.

```ts
import { McpServer } from '@modelcontextprotocol/server';
import { ApiServer } from '@technomoron/apicore-server';
import { attachMcp } from '@technomoron/apicore-mcp';

const api = new ApiServer({ authApi: false, origins: [], devMode: false });
attachMcp(api, {
	endpoint: '/mcp',
	auth: 'local',
	createServer({ headers }) {
		if (headers.origin) return { status: 403, error: 'Browser requests are disabled' };
		const server = new McpServer({ name: 'greetings', version: '1' });
		server.registerTool('hello', {}, async () => ({ content: [{ type: 'text', text: 'Hello' }] }));
		return server;
	}
});
await api.fastify.listen({ path: '/run/greetings/mcp.sock' });
```

## OAuth

Configure and register ApiCore's `OAuthAuthorizationServer` with the application's issuer, token
store, login and grant policy. Pass the registered provider to `attachMcp` with `auth: 'bearer'`,
`resource: 'https://example.org/mcp'`, `endpoint: '/mcp'` and `requiredScopes: ['read']`.
The provider verifies each token before `createServer({ claims, scopes, headers, signal, onClose })`
runs. Check application permissions for `claims.sub` and `claims.client_id` on every call.
The route publishes `/.well-known/oauth-protected-resource/mcp` and points bearer challenges there.
Use `preserveGet: true` if the application already handles GET at the endpoint.

Return a fresh SDK server or a rejection such as `{ status: 403, error: 'Access denied' }`.
Register cleanup immediately with `onClose(() => store.close())`. Callbacks run in reverse order
after the SDK server closes, including on errors. Pass `signal` to cancellable work to stop on disconnect.
The caller owns listener startup and shutdown. Without `sessions`, requests are independent.
GET and DELETE return 405 unless GET is reserved for the application.

Run `pnpm test` after building to exercise a standalone service with the SDK client.

## Stateful service for legacy clients

Add `sessions` to keep one SDK server and transport alive across requests. This example
assumes an existing ApiCore listener and a registered OAuth provider for the specified resource.

```ts
const endpoint = attachMcp(api, {
	endpoint: '/tools',
	auth: 'bearer',
	provider,
	resource: 'https://example.org/tools',
	requiredScopes: ['read'],
	sessions: { maxSessions: 500, maxSessionsPerOwner: 5, idleTimeoutMs: 600_000 },
	createServer() {
		const server = new McpServer({ name: 'counter', version: '1' });
		let count = 0;
		server.registerTool('increment', {}, async () => ({
			content: [{ type: 'text', text: String(++count) }]
		}));
		return server;
	}
});
```

The factory runs at initialization. Its identity and headers describe that request.
For current bearer details use the SDK handler's `ctx.http?.authInfo`. Never log the bearer value.
The factory's `signal` and `onClose` last for the session. One disconnected SSE stream
leaves the session available for reconnect. DELETE, expiry, explicit closure and Fastify
shutdown abort the session and release its resources.

- POST initializes a session or sends messages. GET opens an SSE stream for notifications.
  DELETE ends a session. Clients send the server-generated `Mcp-Session-Id` on follow-up requests.
  Missing IDs on follow-up requests return 400. Unknown, expired or mismatched sessions return 404.
  See the [Streamable HTTP specification](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports).
- Each bearer request goes through ApiCore verification. The binding includes issuer, subject,
  OAuth client, resource and sorted scopes. Refresh can keep that binding. A new grant with
  identical values can also resume the connection if the client has its ID.
- To enforce application policy, supply `sessions.authorize({ claims, scopes, headers })`.
  Check current permissions and return a stable partition string, such as a verified tenant
  and permission revision, or return `{ status: 403, error: 'Access denied' }`. Never use
  a caller-provided tenant name without verifying access. Local stateful routes require
  `sessions.authorize({ headers })` to authenticate every request and supply a nonempty owner key.
  Restrict local listeners to trusted callers and check browser origins.
- For separate logins by the same account, a provider can include a stable login identifier
  in its verified claims and return it as the partition. ApiCore 1.2.1 rotates the token
  record's session ID on refresh. It does not issue a stable OAuth login claim. A browser
  service could instead validate its own session cookie on each request. Either approach
  still allows several MCP connections per login.
- Defaults are 1,000 sessions per endpoint, the same limit per owner, 15 minutes idle since
  the last POST, and 8 hours total lifetime. Set `maxLifetimeMs` to adjust the latter.
  Capacity exhaustion returns 503. Active streams recheck access every 30 seconds
  (`revalidateMs`) and close at token expiry. Use `endpoint.closeSession(id)` for immediate
  application-driven termination. Inspect `endpoint.sessionCount` or call `await endpoint.close()`
  to stop accepting requests and dispose all sessions.
- Sessions live in one process. Use sticky routing when deploying several workers.
  Clients must initialize again after a restart. For replay within a live session,
  `createEventStore(sessionId)` can supply an SDK EventStore. Isolate events by session,
  limit retention and dispose application storage with `onClose`. Replay is optional.
