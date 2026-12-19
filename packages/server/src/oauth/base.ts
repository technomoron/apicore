import type { AuthCode, OAuthClient } from './types.js';

// A null issuer selects legacy codes. Omitted filters preserve existing direct store calls.
export function matchesCodeIssuer(code: AuthCode, issuer?: string | null): boolean {
	if (issuer === undefined) return true;
	if (issuer === null) {
		return !code.metadata || (!('oauthIssuer' in code.metadata) && !('oauthResources' in code.metadata));
	}
	return code.metadata?.oauthIssuer === issuer;
}

/** Base contract for OAuth client/auth-code persistence backends. */
export abstract class OAuthStore {
	/** Fetch an OAuth client by id. */
	public abstract getClient(clientId: string): Promise<OAuthClient | null>;
	/** Create an OAuth client. */
	public abstract createClient(input: OAuthClient): Promise<OAuthClient>;
	/** Verify an OAuth client secret. */
	public abstract verifyClientSecret(clientId: string, secret: string | null): Promise<boolean>;
	/** Persist an authorization code. */
	public abstract createAuthCode(code: AuthCode): Promise<void>;
	// Check client and issuer before deletion. A null issuer requires a legacy code.
	public abstract consumeAuthCode(code: string, clientId?: string, issuer?: string | null): Promise<AuthCode | null>;
	/** Close underlying resources. */
	public abstract close(): Promise<void>;
}

export type { OAuthClient, AuthCode } from './types.js';
