# MCP migration and verification

Tested on Linux with Node 24.20.0, pnpm 11.17.0 for ApiCore and pnpm 10.34.5 for Agent Brain.

| Repository | Starting revision | Candidate |
| --- | --- | --- |
| ApiCore | `0b7aa77a603cd99e403f20d742e203612e8e5b66` | Server 1.2.1 and MCP 0.1.0 |
| Agent Brain | `632e04acf2c7b8b3078c687555607e2409516a9d` plus existing working changes | 0.1.8 working tree with SDK 1.32.1 |

## Migration

Before the split, both Brain entry points constructed the SDK transport, hijacked the
Fastify response and closed the request's server and store. Remote Brain also implemented
protected-resource metadata, origin checks, bearer challenges and token verification calls.
ApiCore Server already provided the listener, authentication adapters, OAuth issuer and token stores.

Use [attachMcp](../packages/mcp/README.md) with an existing ApiServer. Install both peers in
the consumer. Register the application store's cleanup as soon as it opens. Keep tool registration
and permissions in the application. Agent Brain still owns its private socket, stdio proxy,
configuration, OAuth login and grant policy, web console, repository selection and BrainStore.
The same tool definitions serve both entry points. No data, socket, CLI or credential migration is required.

Brain omits the optional `sessions` setting on both routes. It resolves project context for
each request. One authorization can cover multiple repositories. Each remote client selects a
repository with `X-Agent-Repository`, and the server intersects user, client and token permissions.
A new connection can read saved project records by ID. Sharing a token does not select a project.
Applications with transient state can use SDK sessions for compatible clients. Keep any
state needed across reconnects in application storage and authorize every supplied handle.

## Reproduction

From ApiCore, with Agent Brain checked out alongside it, run the following commands.

```sh
pnpm install --frozen-lockfile
pnpm run cleanbuild
pnpm run lint
pnpm -r lint
pnpm test
bash scripts/test-mcp-packages.sh ../agent-brain
pnpm run release:check
agent-run check .
```

The package test uses npm pack, runs an authenticated API without MCP, then installs MCP and
runs the SDK tests and TypeScript consumer. It copies the Brain working tree to a temporary
directory, installs both tarballs there, checks entry files against their archives, verifies
shared peer resolution, runs `pnpm build` and runs `pnpm --filter @technomoron/agent-brain test`.
Temporary dependencies stay outside both worktrees. With no argument it tests only ApiCore.

For additional checks in Agent Brain, use the following commands. The compatibility check
expects the previously installed Agent Brain CLI on PATH. It starts isolated test services.

```sh
pnpm --filter @technomoron/agent-brain test
pnpm --filter @technomoron/agent-brain release:preflight
BRAIN_TEST_PREVIOUS_CLI="$(readlink -f "$(command -v agent-brain)")" node --test packages/agent-brain/scripts/test-mcp.cjs
pnpm --filter @technomoron/agent-brain release:check
```

## Results

| Check | Result |
| --- | --- |
| Baseline | Server 368, client 43 and Brain 103 tests passed. The preinstalled SQLite binary required newer system libraries. Rebuilding it locally restored the baseline. |
| Build and tests | ApiCore clean build and lint passed. Server 368, client 43 and MCP 4 tests passed. Brain build and 106 tests passed against the tarballs. |
| Server independence and reuse | A clean Server installation rejected anonymous requests and accepted a signed token. The standalone MCP consumer initialized, listed and called tools without Brain. ESM, CommonJS and declarations resolved. |
| Local | CLI, socket, stdio, initialization, tool list, status, seeded context and restart passed. The installed 0.1.8 proxy and candidate service also worked in both upgrade orders. |
| Remote | Loopback HTTP behind a simulated HTTPS public origin passed metadata, PKCE, initialization, list, read, refresh and revocation checks. The console tests also passed password, TOTP and replay checks. |
| Isolation and permissions | Discovery filtering, denied writes, write and read-back, review checks, changed profiles and shared scopes passed. Concurrent clients with one token kept two projects separate. Shared and independent clients read the same authorized record. |
| Credentials and protocol | Missing, invalid, expired, revoked and wrong-audience tokens were rejected. Root and custom paths retained GET and DELETE behavior, challenges, malformed-message errors, unknown-tool handling and the baseline digest of read and write tool lists. |
| Lifecycle | Aborted requests, setup and tool failures, subsequent calls, stateful counters, identity and scope isolation, token rotation, SSE notifications and policy changes, capacity, idle expiry, DELETE and shutdown passed. |
| Preflight | Frozen install and Brain release preflight passed with the candidate served by a temporary registry and published Server 1.2.1. Both Git release checks stopped at dirty worktrees. The agent-run check reported a stale external Codex runtime configuration. |

Windows named pipes, external MySQL/PostgreSQL services, deployed TLS proxies, optional SSE
event replay and live third-party agent forks were not tested. Tests used real SDK clients.
The 0.1.0 candidate supported protocol versions through 2025-11-25. See the [MCP package documentation](../packages/mcp/README.md#protocol-versions) for current protocol support.

## Release and rollback

Keep the current service running during candidate verification. Confirm Server 1.2.1 availability,
publish MCP 0.1.0 first, then verify or refresh the Brain lockfile integrity against npm and repeat
the clean install and preflight before releasing a new Brain version. A fresh public-registry
install of the modified Brain checkout requires that publication. See
[issue 15](https://github.com/technomoron/apicore/issues/15) and the [release policy](release-policy.md).
Keep the previous service and proxy binaries available. Reverting the deployment requires
no data conversion. No tag, publication or service replacement was performed during verification.
