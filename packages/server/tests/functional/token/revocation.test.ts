import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it, onTestFinished } from 'vitest';

import { JsonTokenStore } from '../../../src/token/json.js';
import { MemoryTokenStore } from '../../../src/token/memory.js';

import type { TokenStore } from '../../../src/token/base.js';

describe.each(['memory', 'json'])('%s token revocation', (backend) => {
	it.each(['save', 'update'])('excludes sessions revoked through %s until deleted', async (operation) => {
		let store: TokenStore;
		if (backend === 'memory') {
			store = new MemoryTokenStore();
		} else {
			const dir = await mkdtemp(join(tmpdir(), 'apicore-sessions-'));
			onTestFinished(() => rm(dir, { recursive: true, force: true }));
			store = new JsonTokenStore(join(dir, 'tokens.json'));
		}
		onTestFinished(() => store.close());
		const token = {
			userId: '1',
			sessionId: 'session',
			accessToken: 'access',
			refreshToken: 'refresh',
			expires: new Date(Date.now() + 60_000)
		};
		const query = { refreshToken: token.refreshToken };
		if (operation === 'save') {
			await store.save({ ...token, status: 'revoked' });
		} else {
			await store.save(token);
			expect(await store.update({ ...query, status: 'revoked' })).toBe(true);
		}

		expect(await store.get(query)).toBeNull();
		expect(await store.get({ accessToken: token.accessToken })).toBeNull();
		expect(await store.get({ sessionId: token.sessionId })).toBeNull();
		expect(await store.list(token.userId)).toEqual([]);
		await store.update({ ...query, status: 'active', expires: new Date(Date.now() + 120_000) });
		expect(await store.get(query)).toBeNull();
		expect(await store.get(query, { includeExpired: true })).toMatchObject({ status: 'revoked' });
		expect(await store.list(token.userId, { includeExpired: true })).toMatchObject([{ status: 'revoked' }]);
		expect(await store.delete(query)).toBe(1);
		expect(await store.get(query, { includeExpired: true })).toBeNull();
	});
});
