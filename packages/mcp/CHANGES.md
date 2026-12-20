CHANGES
========

Version 0.2.0 (2026-12-20)
--------------------------

* Support MCP 2026-07-28 discovery and per-request capabilities alongside legacy Streamable HTTP sessions.
* **Breaking** Use `@modelcontextprotocol/server@^2.6.0` for server factories and `ctx.http?.authInfo` in tool handlers.

Version 0.1.0 (2026-12-18)
--------------------------

* Add stateless Streamable HTTP routes with local and OAuth bearer policies, request-specific tools and cleanup.
* Support stateful MCP connections with per-request access checks, SSE notifications, optional event replay, expiry and capacity limits.
