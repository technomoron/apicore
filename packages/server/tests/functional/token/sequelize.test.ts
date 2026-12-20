import { createHash } from 'node:crypto';

import { expect, it } from 'vitest';

import { SequelizeTokenStore } from '../../../src/token/sequelize.js';
import { describeSequelizeSuite, listSequelizeTables } from '../../helpers/sequelize-targets.js';

import { runTokenStoreSuite } from './token-store-suite.js';

import type { Sequelize } from 'sequelize';

await describeSequelizeSuite('SequelizeTokenStore', ({ target, getSequelize }) => {
	runTokenStoreSuite(target.label, async () => {
		const sequelize = getSequelize();
		const store = new SequelizeTokenStore({ sequelize });
		await sequelize.sync({ force: true });

		return {
			store,
			cleanup: async () => {}
		};
	});

	it('supports table prefixes', async () => {
		const sequelize = getSequelize();
		new SequelizeTokenStore({ sequelize, tablePrefix: 'myapp_' });
		await sequelize.sync({ force: true });

		const tables = await listSequelizeTables(sequelize);
		expect(tables).toContain('myapp_jwttokens');
	});

	it('uses unbounded text columns for access and refresh JWT values', async () => {
		const sequelize = getSequelize();
		new SequelizeTokenStore({ sequelize });
		await sequelize.sync({ force: true });

		const columns = await sequelize.getQueryInterface().describeTable('jwttokens');
		expect(String(columns.access?.type ?? '')).toContain('TEXT');
		expect(String(columns.refresh?.type ?? '')).toContain('TEXT');
	});

	it('indexes the token lookup columns', async () => {
		const sequelize = getSequelize();
		new SequelizeTokenStore({ sequelize });
		await sequelize.sync({ force: true });

		expect(await indexedColumns(sequelize)).toEqual(
			expect.arrayContaining(['user_id', 'session_id', 'access_hash', 'refresh_hash'])
		);
	});

	it('adds digest columns to older token tables and backfills them on request', async () => {
		const sequelize = getSequelize();
		new SequelizeTokenStore({ sequelize });
		await sequelize.sync({ force: true });
		const queryInterface = sequelize.getQueryInterface();
		await queryInterface.removeColumn('jwttokens', 'access_hash');
		await queryInterface.removeColumn('jwttokens', 'refresh_hash');
		await queryInterface.bulkInsert('jwttokens', [legacyRow('legacy')]);

		const store = new SequelizeTokenStore({ sequelize });
		// Rows without digests still resolve by raw value until they are backfilled.
		expect(await store.get({ refreshToken: 'legacy-refresh' })).toMatchObject({ accessToken: 'legacy-access' });
		expect(await queryInterface.describeTable('jwttokens')).toMatchObject({
			access_hash: expect.anything(),
			refresh_hash: expect.anything()
		});

		expect(await store.backfillDigests()).toBe(1);
		const digests = await store.Tokens.findOne({
			attributes: ['access_hash', 'refresh_hash'],
			where: { refresh: 'legacy-refresh' },
			raw: true
		});
		expect(digests).toEqual({ access_hash: sha256('legacy-access'), refresh_hash: sha256('legacy-refresh') });
		expect(await store.get({ accessToken: 'legacy-access', userId: '1' })).toMatchObject({
			refreshToken: 'legacy-refresh'
		});
		expect(await store.update({ refreshToken: 'legacy-refresh', accessToken: 'rotated-access' })).toBe(true);
		expect(await store.get({ accessToken: 'rotated-access' })).toMatchObject({ refreshToken: 'legacy-refresh' });
		expect(await store.backfillDigests()).toBe(0);
	});

	it('clips over-long session metadata to the column widths', async () => {
		const sequelize = getSequelize();
		const store = new SequelizeTokenStore({ sequelize });
		await sequelize.sync({ force: true });
		const long = 'x'.repeat(300);

		await store.save({
			accessToken: 'access-long',
			refreshToken: 'refresh-long',
			userId: '1',
			domain: long,
			fingerprint: long,
			label: long,
			browser: long,
			device: long,
			ip: long,
			os: long,
			loginType: long
		});
		const saved = await store.get({ refreshToken: 'refresh-long' });
		expect(saved).toMatchObject({
			domain: 'x'.repeat(64),
			fingerprint: 'x'.repeat(64),
			label: 'x'.repeat(128),
			browser: 'x'.repeat(64),
			device: 'x'.repeat(64),
			ip: 'x'.repeat(45),
			os: 'x'.repeat(64),
			loginType: 'x'.repeat(64)
		});

		expect(await store.get({ refreshToken: 'refresh-long', label: long })).not.toBeNull();

		await store.update({ refreshToken: 'refresh-long', label: '🔑'.repeat(200) });
		const updated = await store.get({ refreshToken: 'refresh-long' });
		expect(updated?.label).toBe('🔑'.repeat(128));
	});
});

// Hash a token the way the store does for its digest columns.
function sha256(value: string): string {
	return createHash('sha256').update(value).digest('hex');
}

// Build a jwttokens row as a version without digest columns would write it.
function legacyRow(prefix: string): Record<string, unknown> {
	const now = new Date();
	return {
		user_id: '1',
		expires: new Date(now.getTime() + 60_000),
		issued_at: now,
		last_seen_at: now,
		access: `${prefix}-access`,
		refresh: `${prefix}-refresh`,
		session_id: `${prefix}-session`,
		domain: '',
		fingerprint: '',
		label: '',
		browser: '',
		device: '',
		ip: '',
		os: '',
		login_type: '',
		session_cookie: false,
		scope: '[]'
	};
}

// List the columns that lead an index on jwttokens.
async function indexedColumns(sequelize: Sequelize): Promise<string[]> {
	const indexes = (await sequelize.getQueryInterface().showIndex('jwttokens')) as Array<{
		fields?: Array<{ attribute?: string }>;
	}>;
	return indexes.map((index) => index.fields?.[0]?.attribute ?? '');
}
