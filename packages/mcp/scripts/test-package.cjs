#!/usr/bin/env node

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const path = require('node:path');

const pkg = require('../package.json');
const result = JSON.parse(
	execFileSync(
		process.platform === 'win32' ? 'npm.cmd' : 'npm',
		['pack', '--dry-run', '--ignore-scripts', '--json'],
		{ cwd: path.resolve(__dirname, '..'), encoding: 'utf8' }
	)
);
const files = new Set(Object.values(result)[0].files.map((file) => file.path));
for (const name of [
	'README.md',
	'CHANGES.md',
	'LICENSE',
	'dist/cjs/package.json',
	...Object.values(pkg.exports['.']),
	'dist/cjs/sessions.js',
	'dist/esm/sessions.js',
	'dist/esm/sessions.d.ts'
]) {
	assert.ok(files.has(name.replace(/^\.\//, '')), 'Packed MCP package is missing ' + name);
}
assert.equal(typeof require(pkg.name).attachMcp, 'function');
import(pkg.name).then((module) => assert.equal(typeof module.attachMcp, 'function'));
