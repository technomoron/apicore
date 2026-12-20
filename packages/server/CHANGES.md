# Changes

Version 1.3.0 (2026-12-20)
--------------------------

- Index the Sequelize token table and look tokens up by SHA-256 digest. Existing tables need a migration: see the README.
- Limit session metadata to the token column widths. Login, refresh, passkey and impersonation requests reject longer values with 400, and the Sequelize token store clips values the server derives, such as User-Agent details and OAuth scope labels.
- Answer 401 instead of 500 when SimpleWebAuthn rejects a passkey response, and log the error.
- Record session and passkey IPs from the request. An `ip` field in login, passkey and impersonation requests is ignored.
- Let new clients use OAuth password login when the attempt counters reach capacity, instead of refusing everyone.
- Count an IPv6 /64 as one client in IP rate-limit policies and AuthModule rate limits.
- Stop the legacy OAuth endpoints from turning an impersonation session into an ordinary session for the target, and from accepting another client's refresh token. Impersonation requests now ignore `clientId`.
- Keep repeated query and form values in request order when signing. Upgrade both ends together if you use repeated fields.
- Limit each client address, or IPv6 /64, to 20 pending OAuth login forms by default.
- Cap refresh lifetimes and set auth cookie Max-Age in seconds.
- **Breaking** Replace `getUser()` with `getUserById()` and `getUserByLoginOrEmail()`. Replace `findUser()` with `findById()` and `findByLoginOrEmail()`.
- Allow another client to start OAuth login when pending forms reach capacity.
- Document the admin role required by uploads purge.
- Reject duplicate logins and emails when updating in-memory users.
- Apply the configured proxy trust policy to OAuth login rate limits.
- Preserve Express response locals across middleware and route handlers.
- Reject revoked sessions during authentication and refresh. The built-in `/v1/me` routes now require an active session for JWT access.
- Keep Sequelize users, tokens, OAuth records and passkeys isolated across connections and table prefixes. Prefixed tables now use prefixed model names.
- Wait for Express middleware callbacks and stop dispatch when middleware responds or reports an error. Middleware and error handlers that declare `next` and neither call it nor respond now leave the request waiting, as in Express.
- Restrict OAuth authorization codes to the token endpoint and issuer that created them.
- Preserve JSON types, array order and empty containers in request signatures. Upgrade both ends together for signed JSON requests.

Version 1.2.2 (2026-12-18)
--------------------------

- Document the optional MCP integration. Server remains independent of the MCP SDK.

Version 1.2.1 (2026-12-05)
-------------------

- Let OAuth applications name their sign-in page and request a separate authenticator challenge only for accounts that require it.

Version 1.2.0 (2026-10-27)
-------------------

- Add ApiErrorLogged, correlated single-line app logs, and automatic unexpected-error masking.
- Allow a custom error log path through server config `logFile`.
- Add application quotas with an async store interface and optional security event sink.
- `RateLimitDecision` now includes `limit` and `remaining`; the previous shape is exported as `LegacyRateLimitDecision`.
- Implementation and tests assisted by OpenAI Codex.

Version 1.1.0 (2026-10-22)
-------------------

- Add an optional generic OAuth authorization server with discovery, browser authorization, S256 PKCE, form-encoded token exchange, resource-bound tokens and refresh rotation.
- Add protected-resource metadata and access-token validation helpers while preserving the existing JSON auth API.
- Add optional password/consent login with a second-factor hook, RFC 6238 verification, confidential service-account grants and private persistent sessions.
- Implementation, documentation and tests were assisted by Codex, OpenAI.

v1.0.0 (2026-08-11)
-------------------

- Initial public release of the Fastify API framework.
- Includes modular authentication, JWT sessions, OAuth, passkeys, API keys, uploads, OpenAPI output, and Sequelize adapters.
- Includes configurable request signing with extensible signers and HMAC-SHA256 support, plus signed raw outbound HTTP requests.
- Requires Node 24 or newer.
