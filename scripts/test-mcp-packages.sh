#!/usr/bin/env bash
# Run after the workspace build. Optionally test a sibling Agent Brain working tree too.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
brain="${1:-}"
if [[ -n "$brain" ]]; then brain="$(cd "$brain" && pwd)"; fi
cd "$tmp"
server="$tmp/$(npm pack "$root/packages/server" --silent)"
mcp="$tmp/$(npm pack "$root/packages/mcp" --silent)"
mkdir consumer
cd consumer
printf '{"private":true}\n' > package.json
npm install --ignore-scripts --no-audit --no-fund "$server"
node --input-type=module <<'JS'
import assert from 'node:assert/strict';
import {randomBytes} from 'node:crypto';
import {ApiServer, ApiModule} from '@technomoron/apicore-server';
for (const name of ['@technomoron/apicore-mcp', '@modelcontextprotocol/server']) {
  assert.throws(() => import.meta.resolve(name), {code:'ERR_MODULE_NOT_FOUND'});
}
class Example extends ApiModule {
  defineRoutes() {
    return [{method:'get',path:'/secure',auth:{type:'yes',req:'any'},handler:async ({tokenData})=>[200,{uid:tokenData.uid}]}];
  }
}
const accessSecret=randomBytes(48).toString('hex');
const api=new ApiServer({authApi:false,accessSecret}).api(new Example({namespace:'/example'})).finalize();
try {
  const url=await api.fastify.listen({host:'127.0.0.1',port:0})+'/api/example/secure';
  assert.equal((await fetch(url)).status,401);
  const {token}=api.jwtSign({uid:'sample'},accessSecret,60);
  const result=await fetch(url,{headers:{authorization:'Bearer '+token}});
  assert.equal(result.status,200);
  assert.equal((await result.json()).data.uid,'sample');
} finally {await api.fastify.close();}
JS
# The tests use the 2.x client for modern calls and the 1.x SDK client for legacy sessions.
npm install --ignore-scripts --no-audit --no-fund "$mcp" @modelcontextprotocol/server@2.6.0 \
  @modelcontextprotocol/client@2.6.0 @modelcontextprotocol/sdk@1.32.1 zod@4.6.7
cp "$root/packages/mcp/tests/"*.mjs .
node --test *.mjs
cat > consumer.mts <<'TS'
import { ApiServer } from '@technomoron/apicore-server';
import { attachMcp } from '@technomoron/apicore-mcp';
import { McpServer } from '@modelcontextprotocol/server';
attachMcp(new ApiServer({authApi:false}), { endpoint:'/tools',auth:'local',
  createServer: () => new McpServer({name:'sample',version:'1'}) });
TS
"$root/packages/mcp/node_modules/.bin/tsc" --ignoreConfig --noEmit --strict --skipLibCheck --module nodenext consumer.mts
if [[ -z "$brain" ]]; then exit 0; fi

# Copy tracked and new source files, including uncommitted edits. Keep the original manifests intact.
cd "$tmp"
mkdir checkout
git -C "$brain" ls-files -z --cached --others --exclude-standard |
  tar -C "$brain" --null -T - -cf - | tar -C checkout -xf -
cd checkout
node - "$server" "$mcp" <<'JS'
const fs=require('node:fs'), file='packages/agent-brain/package.json', pkg=require('./'+file);
pkg.dependencies['@technomoron/apicore-server']='file:'+process.argv[2];
pkg.dependencies['@technomoron/apicore-mcp']='file:'+process.argv[3];
fs.writeFileSync(file,JSON.stringify(pkg));
JS
pnpm install --no-frozen-lockfile
(
  cd packages/agent-brain
  node <<'JS'
const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {createRequire}=require('node:module');
const fromMcp=createRequire(require.resolve('@technomoron/apicore-mcp'));
for (const name of ['@technomoron/apicore-mcp','@technomoron/apicore-server']) {
  const entry=require.resolve(name);
  const pkg=require(path.resolve(path.dirname(entry),'../../package.json'));
  console.log(name,pkg.version,entry);
  const candidate=path.join(process.cwd(),'..','..','..',name.slice(1).replace('/','-')+'-'+pkg.version+'.tgz');
  const source=require('node:child_process').execFileSync('tar',['-xOzf',candidate,'package/'+pkg.main.replace(/^\.\//,'')]);
  assert.deepEqual(fs.readFileSync(entry),source);
  assert.ok(entry.includes('.tgz'),entry);
  assert.ok(fs.existsSync(path.resolve(path.dirname(entry),'../../',pkg.types)));
}
for (const name of ['@technomoron/apicore-server','@modelcontextprotocol/server']) {
  assert.equal(fromMcp.resolve(name),require.resolve(name));
}
JS
)
pnpm build
pnpm --filter @technomoron/agent-brain test
