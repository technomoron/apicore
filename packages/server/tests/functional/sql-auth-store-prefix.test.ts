import { expect, it } from 'vitest';

import { SqlAuthStore } from '../../src/auth-api/sql-auth-store';
import { describeSequelizeSuite, listSequelizeTables } from '../helpers/sequelize-targets.js';

// Write the same identifiers in both stores with distinguishable values.
async function populate(store: SqlAuthStore, label: string) {
	const user = await store.userStore.createUser({ login: 'shared', email: `${label}@example.com`, password: 'test' });
	const userId = String(store.getUserId(user));
	const expires = new Date(Date.now() + 60_000);
	await store.storeToken({ userId, accessToken: label, refreshToken: 'shared', expires });
	await store.oauthStore.createClient({ clientId: 'shared', redirectUris: [], name: label });
	await store.createAuthCode({ code: 'shared', clientId: 'shared', userId, scope: [label] });
	await store.passkeyStore!.saveCredential({
		userId,
		credentialId: Buffer.from('shared'),
		publicKey: Buffer.from(label),
		counter: 0,
		backedUp: false,
		deviceType: 'singleDevice'
	});
	await store.passkeyStore!.saveChallenge({
		challenge: 'shared',
		action: 'register',
		login: label,
		userId,
		expiresAt: expires
	});
}

// Verify the records reached through each of the six default models.
async function checkRecords(store: SqlAuthStore, label: string) {
	expect((await store.getUserByLoginOrEmail('shared'))?.email).toBe(`${label}@example.com`);
	expect((await store.getToken({ refreshToken: 'shared' }))?.accessToken).toBe(label);
	expect((await store.getClient('shared'))?.name).toBe(label);
	expect((await store.consumeAuthCode('shared', 'shared'))?.scope).toEqual([label]);
	expect((await store.passkeyStore!.findCredentialById(Buffer.from('shared')))?.publicKey.toString()).toBe(label);
	expect((await store.passkeyStore!.getChallenge('shared'))?.login).toBe(label);
}

await describeSequelizeSuite('SqlAuthStore table prefixes', ({ target, getSequelize }) => {
	it.each(['shared', 'separate'])('isolates prefixed stores with %s Sequelize connections', async (mode) => {
		const db = getSequelize();
		const other = mode === 'shared' ? db : await target.create();
		try {
			const first = new SqlAuthStore({ sequelize: db, tablePrefix: 'first_', bcryptRounds: 4 });
			const models = Object.values(db.models);
			const second = new SqlAuthStore({ sequelize: other, tablePrefix: 'second_', bcryptRounds: 4 });
			expect(models).toHaveLength(6);
			for (const model of models) {
				expect(model.sequelize).toBe(db);
				expect(model.getTableName()).toMatch(/^first_/);
				expect(db.models[model.name]).toBe(model);
			}

			await db.sync({ force: true });
			if (other === db) {
				// SQLite allows only one transaction at a time on a connection.
				await populate(first, 'first');
				await populate(second, 'second');
				await checkRecords(first, 'first');
				await checkRecords(second, 'second');
			} else {
				await other.sync({ force: true });
				await Promise.all([populate(first, 'first'), populate(second, 'second')]);
				await Promise.all([checkRecords(first, 'first'), checkRecords(second, 'second')]);
			}
		} finally {
			if (other !== db) await other.close();
		}
	});

	it('applies global and per-module table prefixes', async () => {
		const sequelize = getSequelize();
		const store = new SqlAuthStore({
			sequelize,
			tablePrefix: 'global_',
			tablePrefixes: {
				token: 'token_',
				oauth: 'oauth_',
				passkey: 'passkey_'
			}
		});

		await store.initialise(true);

		const tables = await listSequelizeTables(sequelize);
		expect(tables).toContain('global_users');
		expect(tables).toContain('token_jwttokens');
		expect(tables).toContain('oauth_oauth_clients');
		expect(tables).toContain('oauth_oauth_codes');
		expect(tables).toContain('passkey_passkey_credentials');
		expect(tables).toContain('passkey_passkey_challenges');

		await store.close();
	});
});
