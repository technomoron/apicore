import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { isIPv6 } from 'node:net';

import { ensureClientInfo } from '../base/client-info.js';

import type { ApiServer } from '../apicore-server.js';
import type { OAuthAuthorizationContext } from './authorization-server.js';
import type { AuthIdentifier } from '../auth-api/types.js';

interface PendingLogin {
	address: string;
	userId?: AuthIdentifier;
	url: string;
	expires: number;
	csrf: string;
	attempts: number;
	scopes: readonly string[];
	resources: readonly string[];
	clientId: string;
}

export interface OAuthPasswordLoginOptions {
	issuer: string;
	/** Application name displayed above the login form. */
	applicationName?: string;
	/** Whether this authenticated user needs a second-factor challenge. */
	requiresSecondFactor?: (user: unknown) => Promise<boolean> | boolean;
	/** Enforce user/client/resource policy before completing consent. */
	allow: (
		userId: AuthIdentifier,
		clientId: string,
		scopes: readonly string[],
		resources: readonly string[]
	) => Promise<boolean> | boolean;
	/** Optional second factor. The application must persist any replay counter. */
	verifySecondFactor?: (user: unknown, code: string) => Promise<boolean> | boolean;
	/** Maximum pending forms. A new client can displace the oldest form at capacity. */
	maxPending?: number;
	/** Maximum pending forms per client address or IPv6 /64. A client's next form replaces its oldest. Defaults to 20. */
	maxPendingPerClient?: number;
}

const escape = (value: string) =>
	value.replace(
		/[&<>"']/g,
		(character) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[character]!
	);
const nonce = () => randomBytes(32).toString('base64url');
const equal = (left: string, right: string) =>
	Buffer.byteLength(left) === Buffer.byteLength(right) && timingSafeEqual(Buffer.from(left), Buffer.from(right));

// Count an IPv6 /64 as one client, because one host can usually choose any address inside it.
function clientGroup(address: string): string {
	const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(address);
	if (mapped) return mapped[1];
	const plain = address.split('%')[0];
	if (!isIPv6(plain)) return address;
	const [head, tail] = plain.toLowerCase().split('::');
	const words = (part?: string) => (part ? part.split(':') : []);
	// An embedded IPv4 address fills the last two 16-bit groups.
	const size = (parts: string[]) => parts.reduce((total, part) => total + (part.includes('.') ? 2 : 1), 0);
	const start = words(head);
	const end = words(tail);
	const groups =
		tail === undefined ? start : [...start, ...Array<string>(8 - size(start) - size(end)).fill('0'), ...end];
	return (
		groups
			.slice(0, 4)
			.map((group) => parseInt(group, 16).toString(16))
			.join(':') + '::/64'
	);
}

/** Optional password/second-factor login and explicit OAuth consent form. */
export class OAuthPasswordLogin {
	private readonly pending = new Map<string, PendingLogin>();
	private readonly approvals = new Map<string, { userId: AuthIdentifier; url: string; expires: number }>();
	private readonly rates = new Map<string, { expires: number; count: number }>();
	private readonly cookie: string;
	private readonly path: string;
	constructor(
		private readonly server: ApiServer,
		private readonly options: OAuthPasswordLoginOptions
	) {
		const issuer = new URL(options.issuer);
		if (issuer.protocol !== 'https:' || issuer.search || issuer.hash)
			throw new Error('Login issuer must use HTTPS');
		this.path = issuer.pathname.replace(/\/$/, '');
		this.cookie = 'apicore_oauth_' + createHash('sha256').update(options.issuer).digest('hex').slice(0, 12);
	}
	// Use the same proxy policy and client grouping for pending forms and password attempts.
	private clientAddress(request: OAuthAuthorizationContext['request']): string {
		return clientGroup(ensureClientInfo({ req: request }, this.server.config.trustProxy).ip ?? request.ip);
	}

	// Replace this client's oldest form at its own limit or at capacity; otherwise displace another client's.
	private reservePendingSlot(address: string): boolean {
		let own: string | undefined;
		let other: string | undefined;
		let owned = 0;
		for (const [id, form] of this.pending) {
			if (form.address === address) {
				own ??= id;
				owned++;
			} else other ??= id;
		}
		const clientFull = owned >= (this.options.maxPendingPerClient ?? 20);
		if (!clientFull && this.pending.size < (this.options.maxPending ?? 1000)) return true;
		const evict = clientFull ? own : (own ?? other);
		return evict !== undefined && this.pending.delete(evict);
	}

	private cleanup(): void {
		for (const map of [this.pending, this.approvals, this.rates]) {
			for (const [key, value] of map) if (value.expires <= Date.now()) map.delete(key);
		}
	}
	// Render the credential or authenticator step without exposing stored credentials.
	private page(id: string, pending: PendingLogin, error = ''): string {
		const factor = pending.userId !== undefined;
		const name = escape(this.options.applicationName ?? 'Account');
		return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>${factor ? 'Verify your identity' : 'Sign in'} · ${name}</title>
<style>
:root{color-scheme:light dark;font-family:system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;color:#19242c;background:#f3f5f6}
*{box-sizing:border-box}body{margin:0;min-height:100svh;display:grid;place-items:center;padding:32px 20px}
main{width:100%;max-width:400px}.brand{font-size:17px;font-weight:700;letter-spacing:-.4px;margin:0 0 32px;display:flex;align-items:center;gap:10px}
.mark{display:grid;place-items:center;width:32px;height:32px;border-radius:10px;background:#244e45;color:white;font-size:18px}
section{background:#fff;border:1px solid #dce2e4;border-radius:18px;padding:32px;box-shadow:0 8px 32px #19242c06}
h1{font-size:26px;letter-spacing:-.8px;line-height:1.2;margin:0 0 10px}p{color:#5d6a72;font-size:14px;line-height:1.6;margin:0 0 26px}
form{display:grid;gap:20px}label{display:grid;gap:8px;font-size:14px;font-weight:600}input{width:100%;min-height:46px;border:1px solid #bdc8cc;border-radius:8px;padding:10px 12px;font:inherit;color:inherit;background:#fff}
input:focus-visible,button:focus-visible,summary:focus-visible{outline:3px solid #549c89;outline-offset:3px}button{min-height:46px;border:0;border-radius:8px;padding:12px 16px;background:#244e45;color:#fff;font:inherit;font-weight:600;cursor:pointer}button:hover{background:#193c34}
.error{background:#fff1f0;border:1px solid #e8b9b4;border-radius:8px;padding:12px;color:#962c25;margin-bottom:20px}
details{margin-top:24px;color:#5d6a72;font-size:12px;line-height:1.6;overflow-wrap:anywhere}summary{cursor:pointer}dl{margin-bottom:0}dt{font-weight:600;margin-top:10px}dd{margin:2px 0 0}
@media(max-width:420px){body{padding:24px 16px}section{padding:24px}.brand{margin-bottom:24px}}
@media(prefers-color-scheme:dark){:root{color:#e6edee;background:#11191c}section{background:#192327;border-color:#344246}p,details{color:#a4b4ba}input{background:#11191c;border-color:#526367}button,.mark{background:#89cbb7;color:#10251e}button:hover{background:#a4ddcb}.error{background:#391f20;border-color:#704043;color:#ffb6ad}}
</style></head><body><main><div class="brand"><span class="mark" aria-hidden="true">${name.charAt(0)}</span>${name}</div>
<section aria-labelledby="title"><h1 id="title">${factor ? 'Verify your identity' : 'Sign in'}</h1>
<p>${factor ? 'Enter the code from your authenticator app.' : 'Use your username and password to continue.'}</p>
${error ? '<p class="error" role="alert">' + escape(error) + '</p>' : ''}
<form method="post" action="${escape(this.path + '/login')}">
<input type="hidden" name="request" value="${id}"><input type="hidden" name="csrf" value="${pending.csrf}">
${
	factor
		? '<label>Authenticator code<input name="code" inputmode="numeric" autocomplete="one-time-code" required maxlength="8" autofocus></label>'
		: '<label>Username<input name="login" autocomplete="username" required maxlength="200" autofocus autocapitalize="none" spellcheck="false"></label><label>Password<input type="password" name="password" autocomplete="current-password" required maxlength="1024"></label>'
}
<button type="submit">${factor ? 'Verify and allow access' : 'Continue'}</button></form></section>
<details><summary>Requested access</summary><dl><dt>Application</dt><dd>${escape(pending.clientId)}</dd><dt>Permissions</dt><dd>${escape(pending.scopes.join(', '))}</dd><dt>Resources</dt><dd>${escape(pending.resources.join(', '))}</dd></dl></details>
</main></body></html>`;
	}

	/** Supply this callback as OAuthAuthorizationServerOptions.authorize. */
	public readonly authorize = async (
		context: OAuthAuthorizationContext
	): Promise<{ userId: AuthIdentifier } | void> => {
		this.cleanup();
		const { request, reply } = context;
		const url = new URL(request.url, this.options.issuer);
		const relative = url.pathname + url.search;
		const approvalId = request.cookies[this.cookie + '_approved'];
		const approved = approvalId ? this.approvals.get(approvalId) : undefined;
		if (approved) {
			this.approvals.delete(approvalId!);
			reply.clearCookie(this.cookie + '_approved', {
				path: this.path || '/',
				secure: true,
				httpOnly: true,
				sameSite: 'lax'
			});
			if (
				approved.url === relative &&
				approved.expires > Date.now() &&
				(await this.options.allow(approved.userId, context.client.clientId, context.scopes, context.resources))
			) {
				return { userId: approved.userId };
			}
		}
		const address = this.clientAddress(request);
		if (!this.reservePendingSlot(address)) {
			reply.code(429).send('Too many pending logins. Try again later.');
			return;
		}
		const id = nonce();
		const pending = {
			address,
			url: relative,
			csrf: nonce(),
			attempts: 0,
			expires: Date.now() + 300000,
			clientId: context.client.clientId,
			scopes: context.scopes,
			resources: context.resources
		};
		this.pending.set(id, pending);
		reply.setCookie(this.cookie, id, {
			path: this.path || '/',
			secure: true,
			httpOnly: true,
			sameSite: 'lax',
			maxAge: 300
		});
		reply
			.header('Cache-Control', 'no-store')
			.header('Referrer-Policy', 'no-referrer')
			.header(
				'Content-Security-Policy',
				"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
			)
			.type('text/html')
			.send(this.page(id, pending));
	};
	public register(): this {
		void this.server.fastify.register(async (app) => {
			app.addContentTypeParser(
				'application/x-www-form-urlencoded',
				{ parseAs: 'string', bodyLimit: 8192 },
				(_request, body, done) => done(null, new URLSearchParams(body as string))
			);
			app.post(this.path + '/login', async (request, reply) => {
				this.cleanup();
				reply
					.header('Cache-Control', 'no-store')
					.header('Referrer-Policy', 'no-referrer')
					.header(
						'Content-Security-Policy',
						"default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
					);
				const origin = request.headers.origin;
				if (origin && origin !== new URL(this.options.issuer).origin)
					return reply.code(403).send('Invalid login origin');
				const key = this.clientAddress(request);
				const rate = this.rates.get(key) ?? { expires: Date.now() + 300000, count: 0 };
				rate.count++;
				this.rates.set(key, rate);
				if (rate.count > 20 || this.rates.size > 10000) return reply.code(429).send('Too many login attempts');
				const body = request.body;
				if (
					!(body instanceof URLSearchParams) ||
					[...new Set(body.keys())].some((name) => body.getAll(name).length !== 1)
				) {
					return reply.code(400).send('Invalid login request');
				}
				const id = body.get('request') ?? '';
				const pending = this.pending.get(id);
				if (!pending || request.cookies[this.cookie] !== id || !equal(body.get('csrf') ?? '', pending.csrf)) {
					return reply.code(403).send('Login expired or invalid. Start authorization again.');
				}
				pending.attempts++;
				if (pending.attempts > 5) {
					this.pending.delete(id);
					return reply.code(429).send('Start authorization again');
				}
				let userId = pending.userId;
				if (userId === undefined) {
					const login = body.get('login') ?? '';
					const password = body.get('password') ?? '';
					if (login.length > 200 || password.length > 1024)
						return reply.code(400).send('Invalid credentials');
					const user = await this.server.getUserByLoginOrEmail(login);
					// Keep unknown-user checks on the normal password verification path.
					const hash = user
						? this.server.getUserPasswordHash(user)
						: '$2b$12$bklvrVeo9p8HMz2ubRyno.2eTMD7CGgI/mPP1Ruj8TyH4YabyR6MK';
					const valid = await this.server.verifyPassword(password, hash);
					if (!user || !valid)
						return reply
							.code(401)
							.type('text/html')
							.send(this.page(id, pending, 'Incorrect username or password.'));
					userId = this.server.getUserId(user);
					if (
						this.options.verifySecondFactor &&
						(!this.options.requiresSecondFactor || (await this.options.requiresSecondFactor(user)))
					) {
						pending.userId = userId;
						pending.csrf = nonce();
						return reply.type('text/html').send(this.page(id, pending));
					}
				} else {
					const user = await this.server.getUserById(userId);
					const code = body.get('code') ?? '';
					if (!user || code.length > 8 || !(await this.options.verifySecondFactor?.(user, code))) {
						return reply
							.code(401)
							.type('text/html')
							.send(this.page(id, pending, 'Invalid authenticator code. Try again.'));
					}
				}

				if (!(await this.options.allow(userId, pending.clientId, pending.scopes, pending.resources))) {
					this.pending.delete(id);
					return reply.code(403).send('Requested access is not permitted');
				}
				this.pending.delete(id);
				if (this.approvals.size >= (this.options.maxPending ?? 1000))
					return reply.code(429).send('Too many pending approvals');
				const approved = nonce();
				this.approvals.set(approved, { userId, url: pending.url, expires: Date.now() + 60000 });
				reply.clearCookie(this.cookie, {
					path: this.path || '/',
					secure: true,
					httpOnly: true,
					sameSite: 'lax'
				});
				reply.setCookie(this.cookie + '_approved', approved, {
					path: this.path || '/',
					secure: true,
					httpOnly: true,
					sameSite: 'lax',
					maxAge: 60
				});
				return reply.redirect(pending.url);
			});
		});
		return this;
	}
}
