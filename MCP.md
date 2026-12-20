# Split ApiCore and migrate Agent Brain

Implement this change in `technomoron/apicore` and `technomoron/agent-brain`.
Deliver two independently consumable packages, `@technomoron/apicore-server` and
`@technomoron/apicore-mcp`. Migrate `@technomoron/agent-brain` to the new
package and prove that its local and remote clients still work. The migration
and passing Agent Brain acceptance tests are required to finish the job.

## 1. Establish the baseline

- Read the workspace manifests, public exports, package build scripts, release
  checks and tests in both repositories. Record the starting revisions and run
  the existing suites before changing behavior.
- Trace both MCP paths in `packages/agent-brain/src/brain/server.ts` and
  `packages/agent-brain/src/brain/remote-server.ts`. Follow calls into
  `packages/server/src` in ApiCore. Inventory the actual ownership of transport,
  OAuth, route registration, identity, tool selection and resource cleanup.
  Some reusable MCP code currently lives in Agent Brain itself.
- Capture the existing client contract in integration tests before extracting
  code. Include the endpoint paths, supported methods, discovery documents,
  authentication challenges, error responses and tool schemas. Use isolated
  fixtures and disposable credentials throughout.

## 2. Define the package boundary

### `@technomoron/apicore-server` (`packages/server`)

Keep the general HTTP/Fastify server, routing, authentication adapters, token
and credential stores, reusable OAuth primitives and other non-MCP features
here. Preserve existing general-purpose imports and behavior. Keep this package
usable without the MCP SDK or `apicore-mcp` installed. Do not introduce a
dependency from the server back to MCP.

### `@technomoron/apicore-mcp` (`packages/mcp`)

Create a separately installable TypeScript package following ApiCore's existing
workspace conventions. Depend on the public ApiCore server API. Extract the
reusable MCP integration from both repositories.

- Provide a typed API to attach MCP routes to an existing ApiCore server.
  Let the caller supply the endpoint, resource identifier, authentication
  policy and a factory for request-specific tool registration and cleanup.
- Own the MCP SDK transport lifecycle, JSON-RPC handling, HTTP method handling,
  resource metadata and bearer challenges. Preserve Agent Brain's stateless
  Streamable HTTP behavior, including `sessionIdGenerator: undefined` and
  `enableJsonResponse: true`.
- Integrate with the server's OAuth and authentication abstractions. Move
  protocol-specific wiring here. Keep issuer configuration, storage choices,
  application permissions and business rules injectable.
- Pass verified identity and granted scopes into the application callbacks.
  Prevent request state leaking between clients. Release transports, servers
  and application resources on success, failure and disconnect.
- Expose public types and entry points. Avoid internal source imports, circular
  dependencies and duplicate incompatible SDK installations. Document the
  dependency versions and how a second service registers a tool.
- Add a minimal executable example or integration fixture that registers a
  harmless tool without importing Agent Brain. Use it to prove the package
  can serve another application.

## 3. Migrate Agent Brain

- Update the package manifest and lockfile. Use the new public API from both
  `serveApiCore` and `createRemoteApi`. Remove superseded route and transport
  implementations once their replacements are covered by tests.
- Keep BrainStore, repository selection, group and profile checks, Brain tool
  definitions, permission decisions, console, configuration and process startup
  in Agent Brain. Retain the stdio proxy and existing socket and remote entry
  points. Reuse the same Brain tool definitions across both modes.
- Preserve existing CLI flags, configuration files, client settings, credential
  formats, tools, input/output schemas and error semantics. Preserve the
  distinction between discovery-only and repository-authorized connections.
  Recheck authorization on tool execution even if a tool was hidden from listing.
- Build and pack both ApiCore packages. Install the candidate artifacts together
  in an isolated Agent Brain checkout before release. Verify the resolved
  versions and runtime imports actually use those artifacts. Keep machine-local
  paths and temporary dependency overrides out of the deliverable.

## 4. Acceptance tests

Automate these checks. Exercise the built processes through real MCP clients
and isolated test repositories. Unit tests of handler functions alone cannot
establish client compatibility.

| Area | Required result |
| --- | --- |
| Server independence | A clean consumer installs only `apicore-server`, starts an ordinary authenticated API and passes its existing tests without MCP. |
| MCP reuse | The independent fixture initializes, lists and calls its tool through the packaged API without Agent Brain installed. |
| Local Agent Brain | Start the actual local service and connect via its stdio proxy and socket. Initialize, list tools, call `brain_status` and read fixture context. Shut down and restart successfully. |
| Remote Agent Brain | Start the actual remote service. Discover metadata, complete the configured OAuth flow with PKCE, initialize, list tools and call an authorized Brain tool over Streamable HTTP. Exercise refresh and revocation. |
| Discovery and isolation | A discovery-only connection can call `list_repositories` and sees only allowed repositories. Direct calls cannot bypass repository, profile, group or scope restrictions. |
| Permissions | Verify an allowed read, a denied write and an authorized write with read-back in a disposable fixture. Verify the existing review permission behavior. |
| Authentication | Missing, invalid, expired, revoked and wrong-resource credentials are rejected before protected tools run. Preserve configured login and TOTP behavior and replay protections. |
| Protocol compatibility | Compare the baseline with the migrated implementation for schemas, results, unsupported methods, malformed requests, unknown tools and both root and custom endpoint paths. |
| Concurrency and cleanup | Run two clients with different permissions concurrently. Verify isolation, cleanup after an aborted request or tool failure, and successful subsequent calls. |
| Packaging | Clean installs resolve public exports, compiled JavaScript and declarations. Both repositories pass their build, test and applicable release checks against the candidate packages. |

Run the following commands in the appropriate workspaces. Also run any lint,
type and release checks required by each repository. Ensure the new package is
included in ApiCore's root clean build and release scripts.

```sh
# technomoron/apicore
pnpm run cleanbuild
pnpm test

# technomoron/agent-brain
pnpm --filter @technomoron/agent-brain test
```

## 5. Hand off the verified change

Document the public API, dependency direction, migration steps and release
order. Include the candidate package versions, Agent Brain revision, exact
verification commands and results for each acceptance test. Identify any
remaining compatibility issues or untested paths. Keep the task open if
either Agent Brain connection mode fails or has not been exercised.
