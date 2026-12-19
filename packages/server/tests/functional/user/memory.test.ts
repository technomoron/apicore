import { expect, it } from 'vitest';

import { MemoryUserStore } from '../../../src/user/memory.js';

import { runUserStoreSuite } from './user-store-suite.js';

runUserStoreSuite('MemoryUserStore', async () => {
	const store = new MemoryUserStore();
	return { store };
});

it('MemoryUserStore enforces maxUsers', async () => {
	const store = new MemoryUserStore({ maxUsers: 1 });
	await store.createUser({
		login: 'one',
		email: 'one@example.com',
		password: 'pw1'
	});
	await expect(
		store.createUser({
			login: 'two',
			email: 'two@example.com',
			password: 'pw2'
		})
	).rejects.toThrow(/maxUsers/i);
});

// Verify that a rejected patch leaves both accounts and indexes intact.
it('rejects duplicate logins and emails before updating either index', async () => {
	const store = new MemoryUserStore();
	const alice = await store.createUser({ login: 'alice', email: 'alice@example.com' });
	const bob = await store.createUser({ login: 'bob', email: 'bob@example.com' });
	for (const patch of [
		{ login: alice.login, email: 'new@example.com' },
		{ login: 'new', email: alice.email }
	]) {
		await expect(store.updateUser(bob.user_id, patch)).rejects.toThrow(/already exists/);
		for (const user of [alice, bob]) {
			expect(await store.findById(user.user_id)).toEqual(user);
			expect(await store.findByLoginOrEmail(user.login)).toEqual(user);
			expect(await store.findByLoginOrEmail(user.email)).toEqual(user);
		}
		expect(await store.findByLoginOrEmail('new')).toBeNull();
		expect(await store.findByLoginOrEmail('new@example.com')).toBeNull();
	}
});
