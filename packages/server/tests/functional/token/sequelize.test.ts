import { expect, it } from 'vitest';

import { SequelizeTokenStore } from '../../../src/token/sequelize.js';
import { describeSequelizeSuite, listSequelizeTables } from '../../helpers/sequelize-targets.js';

import { runTokenStoreSuite } from './token-store-suite.js';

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
