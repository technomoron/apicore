# Changes

v1.1.0 (2026-12-20)
-------------------

* Deprecate the `ip` login metadata field. The server now records the request address.
* Keep repeated query and form values in request order when signing. Upgrade both ends together if you use repeated fields.
* Redact credentials from login and logout response headers in debug logs.
* Stop automatically retrying timed-out POST requests.
* Preserve JSON types, array order and empty containers in request signatures. Upgrade both ends together for signed JSON requests.

v1.0.1 (2026-12-18)
-------------------

* Clarify which client to use for MCP tools. The HTTP client API is unchanged.

v1.0.0 (2026-08-11)
-------------------
* Initial public release of the HTTP client for apicore server APIs.
* Includes authentication, token refresh, API keys, multipart requests, configurable API paths, and typed responses.
* Includes extensible request signing with HMAC-SHA256 and header or parameter transport.
* Requires Node 24 or newer.
