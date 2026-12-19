import type { AuthIdentifier } from './types.js';
import type { PasskeyUserDescriptor } from '../passkey/types.js';

export type PasskeyUserLookup = { userId?: AuthIdentifier; login?: string };

export function createPasskeyUserResolver<UserAttributes>(params: {
	findById: (id: AuthIdentifier) => Promise<UserAttributes | null>;
	findByLoginOrEmail: (login: string) => Promise<UserAttributes | null>;
	mapper?: (user: UserAttributes) => PasskeyUserDescriptor;
	toDescriptor: (user: UserAttributes) => PasskeyUserDescriptor;
}): (lookup: PasskeyUserLookup) => Promise<PasskeyUserDescriptor | null> {
	return async (lookup) => {
		const found =
			lookup.userId !== undefined
				? await params.findById(lookup.userId)
				: await params.findByLoginOrEmail(lookup.login ?? '');
		if (!found) {
			return null;
		}
		return (params.mapper ?? params.toDescriptor)(found);
	};
}
