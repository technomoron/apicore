import { randomUUID } from 'node:crypto';

import { NodeStreamableHTTPServerTransport } from '@modelcontextprotocol/node';

import type { EventStore, McpServer } from '@modelcontextprotocol/server';
import type { ServerResponse } from 'node:http';

export interface SessionOptions {
	maxSessions?: number;
	maxSessionsPerOwner?: number;
	idleTimeoutMs?: number;
	maxLifetimeMs?: number;
	/** Recheck access while an SSE stream is open. */
	revalidateMs?: number;
	/** Provide an isolated replay store per session. */
	createEventStore?(sessionId: string): EventStore;
}

export interface McpEndpoint {
	readonly sessionCount: number;
	closeSession(id: string): Promise<void>;
	close(): Promise<void>;
}

function limits(options: SessionOptions) {
	const values = {
		maxSessions: options.maxSessions ?? 1000,
		maxSessionsPerOwner: options.maxSessionsPerOwner ?? options.maxSessions ?? 1000,
		idleTimeoutMs: options.idleTimeoutMs ?? 900000,
		maxLifetimeMs: options.maxLifetimeMs ?? 28800000,
		revalidateMs: options.revalidateMs ?? 30000
	};
	for (const [name, value] of Object.entries(values)) {
		if (!Number.isSafeInteger(value) || value <= 0 || value > 2147483647) throw new RangeError('Invalid ' + name);
	}
	return values;
}

/** One SDK instance per initialized connection. Neither credentials nor transports belong in a shared token store. */
export class Sessions implements McpEndpoint {
	private readonly exchanges = new Map<ServerResponse, Promise<void>>();
	private readonly active = new Map<string, Session>();
	private readonly counts = new Map<string, number>();
	private readonly closing = new Set<Promise<void>>();
	readonly settings: ReturnType<typeof limits>;
	stopped = false;

	constructor(
		readonly options: SessionOptions,
		readonly report: (error: unknown) => void
	) {
		this.settings = limits(options);
	}

	get sessionCount() {
		return this.active.size;
	}

	find(id: string, owner: string): Session | undefined {
		const session = this.active.get(id);
		if (!session || session.owner !== owner || !session.ready) return;
		if (session.deadline <= Date.now()) {
			void session.close();
			return;
		}
		return session;
	}

	open(owner: string): Session | undefined {
		const count = this.counts.get(owner) ?? 0;
		if (
			this.stopped ||
			this.active.size + this.closing.size >= this.settings.maxSessions ||
			count >= this.settings.maxSessionsPerOwner
		)
			return;
		const session = new Session(owner, this);
		this.active.set(session.id, session);
		this.counts.set(owner, count + 1);
		return session;
	}

	remove({ id, owner }: Session, done: Promise<void>) {
		this.active.delete(id);
		const remaining = (this.counts.get(owner) ?? 1) - 1;
		if (remaining) this.counts.set(owner, remaining);
		else this.counts.delete(owner);
		this.closing.add(done);
		done.catch(this.report).finally(() => this.closing.delete(done));
	}

	// A modern streaming call can outlive the listener without occupying a legacy session slot.
	trackExchange(response: ServerResponse, resources: AsyncDisposableStack) {
		const done = new Promise<void>((resolve) => {
			resources.defer(() => {
				this.exchanges.delete(response);
				resolve();
			});
		});
		this.exchanges.set(response, done);
	}

	async closeSession(id: string) {
		await this.active.get(id)?.close();
	}

	async close() {
		this.stopped = true;
		for (const session of this.active.values()) void session.close();
		for (const response of this.exchanges.keys()) response.destroy();
		await Promise.allSettled([...this.closing, ...this.exchanges.values()]);
	}
}

export class Session {
	readonly id = randomUUID();
	readonly controller = new AbortController();
	readonly resources = new AsyncDisposableStack();
	readonly transport: NodeStreamableHTTPServerTransport;
	ready = false;
	private readonly expires: number;
	private timer?: NodeJS.Timeout;
	private closing?: Promise<void>;
	deadline = 0;

	constructor(
		readonly owner: string,
		private readonly pool: Sessions
	) {
		this.expires = Date.now() + pool.settings.maxLifetimeMs;
		this.transport = new NodeStreamableHTTPServerTransport({
			sessionIdGenerator: () => this.id,
			eventStore: pool.options.createEventStore?.(this.id),
			onsessioninitialized: () => {
				this.ready = true;
			}
		});
		this.transport.onclose = () => {
			void this.close();
		};
		this.touch();
	}

	touch() {
		if (this.closing) return;
		clearTimeout(this.timer);
		this.deadline = Math.min(this.expires, Date.now() + this.pool.settings.idleTimeoutMs);
		this.timer = setTimeout(() => {
			void this.close();
		}, this.deadline - Date.now()).unref();
	}

	async connect(server: McpServer) {
		this.resources.defer(() => server.close());
		await server.connect(this.transport);
	}

	close(): Promise<void> {
		if (!this.closing) {
			clearTimeout(this.timer);
			this.closing = Promise.resolve().then(async () => {
				this.controller.abort();
				try {
					await this.transport.close();
				} finally {
					await this.resources.disposeAsync();
				}
			});
			this.pool.remove(this, this.closing);
		}
		return this.closing;
	}
}
