# First release of @technomoron/apicore-mcp

The target is public version `0.1.0`, tag `mcp-v0.1.0`, from `technomoron/apicore`.
The [first public publish creates the package](https://docs.npmjs.com/creating-and-publishing-an-organization-scoped-package/).
The npm account performing the publish needs permission to create packages in the existing
`@technomoron` scope. No new organization or placeholder version is needed.

## 1. Check npm and GitHub access

- [ ] Verify the npm account, its email and 2FA, and access to the `@technomoron` scope.
  For local account checks run `npm login --registry=https://registry.npmjs.org/` if needed,
  then `npm whoami`. Local login is optional for the GitHub Actions path.
- [ ] Confirm the first publish can use the repository's
  [NPM_TOKEN secret](https://github.com/technomoron/apicore/settings/secrets/actions).
  In npm account settings, check that the granular token is valid, has read/write access
  to packages in the `@technomoron` scope including new packages, permits the runner's
  network, and has [bypass 2FA enabled for automated publishing](https://docs.npmjs.com/requiring-2fa-for-package-publishing-and-settings-modification/).
  Organization management permissions alone are insufficient. If a token is limited to
  Server and Client, it cannot publish this new package. Preserve access for the other
  workflows when rotating a shared secret. Never put credentials in Git or release logs.
- [ ] Confirm Actions is enabled and the release operator can push the MCP tag.
  The workflow needs `contents: write` for the GitHub release and `id-token: write` for OIDC.
- [ ] Run `npm view @technomoron/apicore-server@1.2.1 version` and
  `npm view @technomoron/apicore-mcp versions --json`. Server 1.2.1 is already available.
  An npm 404 for the new package is expected before publication. Verify access if the name
  could already exist privately. Check `git ls-remote --tags origin refs/tags/mcp-v0.1.0`
  for a conflicting release tag.

## 2. Prepare and verify the candidate

- [ ] Review the scope with `git status -sb` and `git diff --stat`, including new files.
  Keep unrelated edits and local planning notes out of the release.
- [ ] Confirm the package name, version, public exports, Node 24 minimum, peer ranges,
  license, README and dated `Version 0.1.0 (YYYY-MM-DD)` heading in `packages/mcp/CHANGES.md`.
  Check the lockfile, root build and release dispatchers, and `.github/workflows/release.yml`.
- [ ] Use Node 24 and pnpm 11.17.0 for ApiCore. Use pnpm 10.34.5 for the sibling
  Agent Brain workspace. Run from the ApiCore root.

```sh
pnpm install --frozen-lockfile
pnpm run cleanbuild
pnpm run lint
pnpm -r lint
pnpm test
bash scripts/test-mcp-packages.sh ../agent-brain
npm pack ./packages/mcp --dry-run
bash scripts/release-package-publish.sh packages/mcp --dry-run
git diff --check
git status -sb
```

- [ ] Review any formatting changes from cleanbuild. Inspect the archive list for both JS
  formats, declarations, the CommonJS package marker, README, CHANGES and LICENSE.
  Exclude secrets and test data. The dry run checks packaging, not npm write permission.
  See [migration checks](mcp-migration.md) for client compatibility and local limitations.

## 3. Release MCP only

- [ ] Commit the reviewed ApiCore changes and merge them into `main` through the usual
  review process. Wait for CI, including database and packaged consumer tests. The
  release workflow must already be present on the tagged commit.
- [ ] Use a clean checkout of the merged, synchronized `main`. Confirm the exact commit
  and review both release checks. Stop on failure or a skip for MCP.

```sh
git fetch origin --tags
git status -sb
git rev-parse HEAD origin/main
pnpm run release:check
pnpm --dir packages/mcp run release:check
```

- [ ] Only after approval to release, create and inspect the **MCP-only** local tag,
  then push just that tag. The root release command also considers Server and Client.

```sh
pnpm --dir packages/mcp run release
git show --no-patch mcp-v0.1.0
git push origin refs/tags/mcp-v0.1.0
```

- [ ] Monitor [Release](https://github.com/technomoron/apicore/actions/workflows/release.yml).
  It checks the tag and main ancestry, builds Server and MCP, tests MCP, packs,
  publishes publicly with the latest tag and attaches the archive to GitHub.
  Do not also publish this version manually.

## 4. Validate and hand off

- [ ] Verify `npm view @technomoron/apicore-mcp@0.1.0 version dist.integrity peerDependencies`,
  `npm view @technomoron/apicore-mcp dist-tags` and `gh release view mcp-v0.1.0`.
  Check the package page, archive and repository links.
- [ ] In an empty temporary directory run the following commands.

```sh
npm init -y
npm install @technomoron/apicore-server@1.2.1 @technomoron/apicore-mcp@0.1.0 @modelcontextprotocol/sdk@1.32.1 zod@4
npm ls @technomoron/apicore-mcp @technomoron/apicore-server @modelcontextprotocol/sdk
node --input-type=module -e "import {attachMcp} from '@technomoron/apicore-mcp'; console.log(typeof attachMcp)"
node -e "console.log(typeof require('@technomoron/apicore-mcp').attachMcp)"
```

- [ ] Both imports should report `function`. If publication failed, check npm before
  retrying. If npm already has the version, complete any missing GitHub release steps
  separately. A published version cannot be reused. Ship corrections as a new patch.
- [ ] Before the next release, consider [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/).
  Select GitHub Actions, owner `technomoron`, repository `apicore`, workflow `release.yml`,
  no environment, and allow direct `npm publish`. Validate the new configuration with a
  successful release within npm's two-day window. Keep the other packages' authentication
  working if eliminating the token for MCP.
- [ ] Keep the current Agent Brain installation in place. In an isolated Brain checkout,
  compare the candidate lockfile integrity with npm and regenerate the dependency entry
  if needed. Review the diff and run `pnpm install --frozen-lockfile`, `pnpm build`,
  `pnpm --filter @technomoron/agent-brain test` and
  `pnpm --filter @technomoron/agent-brain release:preflight`. Repeat the mixed-version
  proxy test in the migration notes. Close [issue 15](https://github.com/technomoron/apicore/issues/15)
  once registry verification passes. Version and release Agent Brain separately.
