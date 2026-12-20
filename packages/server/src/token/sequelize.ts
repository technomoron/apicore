import { createHash } from 'node:crypto';

import {
	CreationOptional,
	DataTypes,
	Model,
	Op,
	type InferAttributes,
	type InferCreationAttributes,
	type ModelStatic,
	type Sequelize,
	type WhereOptions
} from 'sequelize';

import { normalizeStringUserId } from '../auth-api/user-id.js';
import {
	applyTablePrefix,
	decodeStringArray,
	encodeStringArray,
	integerIdType,
	tableOptions
} from '../sequelize-utils.js';

import { assertTokenLookupField, hasTokenDeleteField, TokenStore } from './base.js';
import { clipTokenMetadata, TOKEN_METADATA_MAX_LENGTH as MAX } from './limits.js';

import type { Token } from './types.js';

class TokenModel
	extends Model<InferAttributes<TokenModel>, InferCreationAttributes<TokenModel>>
	implements InferAttributes<TokenModel>
{
	declare token_id: CreationOptional<number>;
	declare user_id: string;
	declare real_user_id: CreationOptional<string | null>;
	declare expires: Date;
	declare issued_at: CreationOptional<Date>;
	declare last_seen_at: CreationOptional<Date>;
	declare access: string;
	declare refresh: string;
	declare access_hash: CreationOptional<string | null>;
	declare refresh_hash: CreationOptional<string | null>;
	declare session_id: CreationOptional<string | null>;
	declare domain: CreationOptional<string>;
	declare fingerprint: CreationOptional<string>;
	declare label: CreationOptional<string>;
	declare browser: CreationOptional<string>;
	declare device: CreationOptional<string>;
	declare ip: CreationOptional<string>;
	declare os: CreationOptional<string>;
	declare client_id: CreationOptional<string | null>;
	declare scope: CreationOptional<string>;
	declare login_type: CreationOptional<string>;
	declare refresh_ttl_seconds: CreationOptional<number | null>;
	declare session_cookie: CreationOptional<boolean>;
}

type TokenModelUpdates = Partial<InferAttributes<TokenModel>>;
type UpdateField<K extends keyof Token> = {
	tokenKey: K;
	modelKey: keyof TokenModelUpdates;
	convert?: (value: NonNullable<Token[K]>) => TokenModelUpdates[keyof TokenModelUpdates];
};
type QueryField<K extends keyof Token> = {
	tokenKey: K;
	modelKey: string;
	accept?: (value: Token[K]) => boolean;
	convert?: (value: NonNullable<Token[K]>) => unknown;
};

const STRING_UPDATE_FIELDS: Array<
	UpdateField<
		keyof Pick<Token, 'label' | 'domain' | 'fingerprint' | 'browser' | 'device' | 'ip' | 'os' | 'loginType'>
	>
> = [
	{ tokenKey: 'label', modelKey: 'label', convert: (value) => clipTokenMetadata(value ?? '', MAX.label) },
	{ tokenKey: 'domain', modelKey: 'domain', convert: (value) => clipTokenMetadata(value ?? '', MAX.domain) },
	{
		tokenKey: 'fingerprint',
		modelKey: 'fingerprint',
		convert: (value) => clipTokenMetadata(value ?? '', MAX.fingerprint)
	},
	{ tokenKey: 'browser', modelKey: 'browser', convert: (value) => clipTokenMetadata(value ?? '', MAX.browser) },
	{ tokenKey: 'device', modelKey: 'device', convert: (value) => clipTokenMetadata(value ?? '', MAX.device) },
	{ tokenKey: 'ip', modelKey: 'ip', convert: (value) => clipTokenMetadata(value ?? '', MAX.ip) },
	{ tokenKey: 'os', modelKey: 'os', convert: (value) => clipTokenMetadata(value ?? '', MAX.os) },
	{ tokenKey: 'loginType', modelKey: 'login_type', convert: (value) => clipTokenMetadata(value ?? '', MAX.loginType) }
];

const TOKEN_QUERY_FIELDS: Array<
	QueryField<keyof Pick<Token, 'sessionId' | 'clientId' | 'domain' | 'fingerprint' | 'label'>>
> = [
	{ tokenKey: 'sessionId', modelKey: 'session_id', accept: Boolean },
	{ tokenKey: 'clientId', modelKey: 'client_id', accept: Boolean },
	{
		tokenKey: 'domain',
		modelKey: 'domain',
		accept: (value) => value !== undefined && value !== null,
		convert: (value) => clipTokenMetadata(value, MAX.domain)
	},
	{
		tokenKey: 'fingerprint',
		modelKey: 'fingerprint',
		accept: (value) => value !== undefined && value !== null,
		convert: (value) => clipTokenMetadata(value, MAX.fingerprint)
	},
	{ tokenKey: 'label', modelKey: 'label', accept: Boolean, convert: (value) => clipTokenMetadata(value, MAX.label) }
];

// Digest columns let token lookups use an index instead of comparing unbounded TEXT values.
const TOKEN_DIGEST_COLUMNS = { access: 'access_hash', refresh: 'refresh_hash' } as const;
const BACKFILL_BATCH_SIZE = 500;

// Hash a token value for its indexed digest column.
function tokenDigest(value: string): string {
	return createHash('sha256').update(value).digest('hex');
}

export type TokenAttributes = InferAttributes<TokenModel>;
export type TokenCreationAttributes = InferCreationAttributes<TokenModel>;

// Bind a fresh TokenModel subclass to this connection and table prefix.
function initTokenModel(sequelize: Sequelize, options: { tablePrefix?: string } = {}): typeof TokenModel {
	class StoreTokenModel extends TokenModel {}
	return StoreTokenModel.init(
		{
			token_id: {
				type: integerIdType(sequelize),
				autoIncrement: true,
				allowNull: false,
				primaryKey: true
			},
			user_id: {
				type: DataTypes.STRING(191),
				allowNull: false
			},
			real_user_id: {
				type: DataTypes.STRING(191),
				allowNull: true,
				defaultValue: null
			},
			expires: {
				type: DataTypes.DATE,
				allowNull: false
			},
			issued_at: {
				type: DataTypes.DATE,
				allowNull: false,
				defaultValue: DataTypes.NOW
			},
			last_seen_at: {
				type: DataTypes.DATE,
				allowNull: false,
				defaultValue: DataTypes.NOW
			},
			access: {
				type: DataTypes.TEXT,
				allowNull: false
			},
			refresh: {
				type: DataTypes.TEXT,
				allowNull: false
			},
			access_hash: {
				type: DataTypes.STRING(64),
				allowNull: true,
				defaultValue: null
			},
			refresh_hash: {
				type: DataTypes.STRING(64),
				allowNull: true,
				defaultValue: null
			},
			session_id: {
				type: DataTypes.STRING(64),
				allowNull: true,
				defaultValue: null
			},
			domain: {
				type: DataTypes.STRING(MAX.domain),
				allowNull: false,
				defaultValue: ''
			},
			fingerprint: {
				type: DataTypes.STRING(MAX.fingerprint),
				allowNull: false,
				defaultValue: ''
			},
			label: {
				type: DataTypes.STRING(MAX.label),
				allowNull: false,
				defaultValue: ''
			},
			browser: {
				type: DataTypes.STRING(MAX.browser),
				allowNull: false,
				defaultValue: ''
			},
			device: {
				type: DataTypes.STRING(MAX.device),
				allowNull: false,
				defaultValue: ''
			},
			ip: {
				type: DataTypes.STRING(MAX.ip),
				allowNull: false,
				defaultValue: ''
			},
			os: {
				type: DataTypes.STRING(MAX.os),
				allowNull: false,
				defaultValue: ''
			},
			login_type: {
				type: DataTypes.STRING(MAX.loginType),
				allowNull: false,
				defaultValue: ''
			},
			refresh_ttl_seconds: {
				type: DataTypes.INTEGER,
				allowNull: true,
				defaultValue: null
			},
			session_cookie: {
				type: DataTypes.BOOLEAN,
				allowNull: false,
				defaultValue: false
			},
			client_id: {
				type: DataTypes.STRING(128),
				allowNull: true,
				defaultValue: null
			},
			scope: {
				type: DataTypes.TEXT,
				allowNull: false,
				defaultValue: '[]'
			}
		},
		{
			...tableOptions(sequelize, 'jwttokens', options.tablePrefix, {
				modelName: applyTablePrefix(options.tablePrefix, TokenModel.name),
				timestamps: false,
				indexes: [
					{ fields: ['user_id'] },
					{ fields: ['session_id'] },
					{ fields: ['access_hash'] },
					{ fields: ['refresh_hash'] }
				]
			})
		}
	);
}

export interface SequelizeTokenStoreOptions {
	sequelize: Sequelize;
	tablePrefix?: string;
	tokenModel?: ModelStatic<TokenModel>;
	tokenModelFactory?: (sequelize: Sequelize, options?: { tablePrefix?: string }) => ModelStatic<TokenModel>;
}

export class SequelizeTokenStore extends TokenStore {
	public readonly Tokens: ModelStatic<TokenModel>;
	private schemaReady = false;
	private schemaReadyPromise?: Promise<void>;
	private digests = false;

	constructor(options: SequelizeTokenStoreOptions) {
		super();
		if (!options?.sequelize) {
			throw new Error('SequelizeTokenStore requires an initialised Sequelize instance');
		}
		this.Tokens =
			options.tokenModel ??
			(options.tokenModelFactory ?? initTokenModel)(options.sequelize, {
				tablePrefix: options.tablePrefix
			});
	}

	public override async save(record: Token): Promise<void> {
		await this.ensureSchema();
		const normalized = this.normalizeToken(record);
		const resolvedUserId = this.normalizeUserId(normalized.userId);
		const resolvedRealUserId = this.resolveRealUserId(normalized.ruid);
		const domain = clipTokenMetadata(normalized.domain, MAX.domain);
		const fingerprint = clipTokenMetadata(normalized.fingerprint, MAX.fingerprint);
		const browser = clipTokenMetadata(normalized.browser, MAX.browser);
		const device = clipTokenMetadata(normalized.device, MAX.device);
		const ip = clipTokenMetadata(normalized.ip, MAX.ip);
		const os = clipTokenMetadata(normalized.os, MAX.os);
		const label = clipTokenMetadata(normalized.label, MAX.label);
		const loginType = clipTokenMetadata(normalized.loginType ?? '', MAX.loginType);
		const refreshTtlSeconds =
			typeof normalized.refreshTtlSeconds === 'number' && normalized.refreshTtlSeconds > 0
				? Math.floor(normalized.refreshTtlSeconds)
				: null;
		const issuedAt = normalized.issuedAt ?? new Date();
		const lastSeenAt = normalized.lastSeenAt ?? issuedAt;
		const sessionCookie = normalized.sessionCookie ?? false;

		const removalWhere: Record<string, unknown> = {
			user_id: resolvedUserId
		};
		if (record.domain !== undefined) {
			removalWhere.domain = domain;
		}
		if (record.fingerprint !== undefined) {
			removalWhere.fingerprint = fingerprint;
		}
		if (normalized.clientId) {
			removalWhere.client_id = normalized.clientId;
		}

		const sequelize = this.Tokens.sequelize;
		if (!sequelize) {
			throw new Error('Token model is not bound to a Sequelize instance');
		}

		await sequelize.transaction(async (transaction) => {
			await this.Tokens.destroy({ where: removalWhere, transaction });
			// Remove stale token collisions before insert. Only include non-empty token values
			// to prevent matching unrelated rows.
			const collisionConditions: WhereOptions[] = [];
			if (normalized.accessToken) {
				collisionConditions.push(this.tokenValueWhere('access', normalized.accessToken));
			}
			if (normalized.refreshToken) {
				collisionConditions.push(this.tokenValueWhere('refresh', normalized.refreshToken));
			}
			if (normalized.sessionId) {
				collisionConditions.push({ session_id: normalized.sessionId });
			}
			if (collisionConditions.length > 0) {
				await this.Tokens.destroy({
					where: { [Op.or]: collisionConditions },
					transaction
				});
			}

			await this.Tokens.create(
				{
					user_id: resolvedUserId,
					real_user_id: resolvedRealUserId,
					access: normalized.accessToken ?? '',
					refresh: normalized.refreshToken,
					...this.digestValues('access', normalized.accessToken ?? ''),
					...this.digestValues('refresh', normalized.refreshToken),
					session_id: normalized.sessionId,
					expires: normalized.expires,
					issued_at: issuedAt,
					last_seen_at: lastSeenAt,
					domain,
					fingerprint,
					label,
					browser,
					device,
					ip,
					os,
					client_id: normalized.clientId ?? null,
					scope: this.encodeScope(normalized.scope),
					login_type: loginType,
					refresh_ttl_seconds: refreshTtlSeconds,
					session_cookie: sessionCookie
				} as TokenCreationAttributes,
				{ transaction }
			);
		});
	}

	// Add columns that tables created by older versions lack, once per store.
	private async ensureSchema(): Promise<void> {
		if (this.schemaReady) {
			return;
		}
		this.schemaReadyPromise ??= this.ensureSchemaOnce().catch((error: unknown) => {
			this.schemaReadyPromise = undefined;
			throw error;
		});
		await this.schemaReadyPromise;
		this.schemaReady = true;
	}

	// Nullable columns are cheap to add; indexes and the digest backfill are left to the application's migration.
	private async ensureSchemaOnce(): Promise<void> {
		const sequelize = this.Tokens.sequelize;
		if (!sequelize) {
			return;
		}
		const queryInterface = sequelize.getQueryInterface();
		const tableName = this.Tokens.getTableName();
		const columns = await queryInterface.describeTable(tableName);
		for (const column of ['session_id', ...Object.values(TOKEN_DIGEST_COLUMNS)]) {
			if (this.Tokens.rawAttributes[column] && !columns[column]) {
				await queryInterface.addColumn(tableName, column, {
					type: DataTypes.STRING(64),
					allowNull: true,
					defaultValue: null
				});
			}
		}
		this.digests = Object.values(TOKEN_DIGEST_COLUMNS).every((column) => this.Tokens.rawAttributes[column]);
	}

	/** Fill the digest columns of rows written before they existed. Returns the number of rows updated. */
	public async backfillDigests(): Promise<number> {
		await this.ensureSchema();
		if (!this.digests) {
			throw new Error('Token model has no access_hash and refresh_hash columns to backfill');
		}
		let updated = 0;
		for (;;) {
			const rows = await this.Tokens.findAll({
				attributes: ['token_id', 'access', 'refresh'],
				where: { [Op.or]: [{ access_hash: null }, { refresh_hash: null }] },
				limit: BACKFILL_BATCH_SIZE
			});
			for (const row of rows) {
				await this.Tokens.update(
					{ access_hash: tokenDigest(row.access), refresh_hash: tokenDigest(row.refresh) },
					{ where: { token_id: row.token_id } }
				);
			}
			updated += rows.length;
			if (rows.length < BACKFILL_BATCH_SIZE) {
				return updated;
			}
		}
	}

	// Match a token value by its indexed digest, or by raw value on rows an older version wrote.
	private tokenValueWhere(column: 'access' | 'refresh', value: string): WhereOptions {
		if (!this.digests) {
			return { [column]: value };
		}
		const digestColumn = TOKEN_DIGEST_COLUMNS[column];
		return {
			[Op.or]: [{ [digestColumn]: tokenDigest(value) }, { [digestColumn]: null, [column]: value }]
		};
	}

	// Digest column values to store next to a token value.
	private digestValues(column: 'access' | 'refresh', value: string): Record<string, string> {
		return this.digests ? { [TOKEN_DIGEST_COLUMNS[column]]: tokenDigest(value) } : {};
	}

	public override async get(query: Partial<Token>, opts?: { includeExpired?: boolean }): Promise<Token | null> {
		assertTokenLookupField(query);
		await this.ensureSchema();
		const model = await this.Tokens.findOne({ where: this.tokenWhere(query, opts) });
		return model ? this.toTokenRecord(model) : null;
	}

	public override async delete(query: Partial<Token>): Promise<number> {
		if (!hasTokenDeleteField(query)) {
			return 0;
		}
		await this.ensureSchema();

		return this.Tokens.destroy({ where: this.tokenWhere(query, { includeExpired: true }) });
	}

	public override async update(params: Partial<Token> & { refreshToken: string }): Promise<boolean> {
		await this.ensureSchema();
		const updates = this.tokenUpdates(params);
		if (Object.keys(updates).length === 0) {
			return false;
		}
		const sequelize = this.Tokens.sequelize;
		if (!sequelize) {
			throw new Error('Token model is not bound to a Sequelize instance');
		}
		return sequelize.transaction(async (transaction) => {
			const [updated] = await this.Tokens.update(updates, {
				where: this.tokenUpdateWhere(params),
				transaction
			});
			return updated > 0;
		});
	}

	public override async list(
		userId: string | number,
		opts: {
			limit?: number;
			offset?: number;
			includeExpired?: boolean;
		} = {}
	): Promise<Token[]> {
		await this.ensureSchema();
		const where: Record<string, unknown> = {
			user_id: this.normalizeUserId(userId)
		};
		if (!(opts.includeExpired ?? false)) {
			where.expires = { [Op.gt]: new Date() };
		}

		const models = await this.Tokens.findAll({
			where,
			order: [['issued_at', 'DESC']],
			limit: opts.limit,
			offset: opts.offset
		});
		return models.map((model) => this.toTokenRecord(model));
	}

	public override async close(): Promise<void> {
		return;
	}

	private normalizeUserId(identifier: string | number): string {
		return normalizeStringUserId(identifier);
	}

	private tokenUpdateWhere(params: Partial<Token> & { refreshToken: string }): WhereOptions {
		const where: WhereOptions[] = [this.tokenValueWhere('refresh', params.refreshToken)];
		if (params.clientId) {
			where.push({ client_id: params.clientId });
		}
		return { [Op.and]: where };
	}

	private tokenUpdates(params: Partial<Token>): TokenModelUpdates {
		const updates: TokenModelUpdates = {};
		this.assignPresent(updates, 'access', params.accessToken);
		if (params.accessToken && this.digests) {
			updates.access_hash = tokenDigest(params.accessToken);
		}
		this.assignPresent(updates, 'session_id', params.sessionId);
		this.assignPresent(updates, 'expires', params.expires);
		this.assignPresent(updates, 'issued_at', params.issuedAt);
		this.assignPresent(updates, 'last_seen_at', params.lastSeenAt);
		if (params.scope !== undefined) {
			updates.scope = this.encodeScope(params.scope);
		}
		for (const field of STRING_UPDATE_FIELDS) {
			this.assignTokenField(updates, params, field);
		}
		if (params.refreshTtlSeconds !== undefined) {
			updates.refresh_ttl_seconds = this.normalizeRefreshTtlSeconds(params.refreshTtlSeconds);
		}
		if (params.sessionCookie !== undefined) {
			updates.session_cookie = params.sessionCookie;
		}
		return updates;
	}

	private assignPresent<K extends keyof TokenModelUpdates>(
		updates: TokenModelUpdates,
		modelKey: K,
		value: TokenModelUpdates[K] | null | undefined
	): void {
		if (value !== undefined && value !== null) {
			updates[modelKey] = value;
		}
	}

	private assignTokenField<K extends keyof Token>(
		updates: TokenModelUpdates,
		params: Partial<Token>,
		field: UpdateField<K>
	): void {
		const value = params[field.tokenKey];
		if (value !== undefined) {
			(updates as Record<string, unknown>)[String(field.modelKey)] = field.convert
				? field.convert(value as NonNullable<Token[K]>)
				: value;
		}
	}

	private normalizeRefreshTtlSeconds(value: Token['refreshTtlSeconds']): number | null {
		return typeof value === 'number' && value > 0 ? Math.floor(value) : null;
	}

	private tokenWhere(query: Partial<Token>, opts?: { includeExpired?: boolean }): WhereOptions {
		const where: Record<string, unknown> = {};
		for (const field of TOKEN_QUERY_FIELDS) {
			this.assignQueryField(where, query, field);
		}
		if (query.userId !== undefined) {
			where.user_id = this.normalizeUserId(query.userId);
		}
		if (!(opts?.includeExpired ?? false)) {
			where.expires = { [Op.gt]: new Date() };
		}
		const tokenConditions: WhereOptions[] = [];
		if (query.refreshToken) {
			tokenConditions.push(this.tokenValueWhere('refresh', query.refreshToken));
		}
		if (query.accessToken) {
			tokenConditions.push(this.tokenValueWhere('access', query.accessToken));
		}
		return tokenConditions.length > 0 ? { ...where, [Op.and]: tokenConditions } : where;
	}

	private assignQueryField<K extends keyof Token>(
		where: Record<string, unknown>,
		query: Partial<Token>,
		field: QueryField<K>
	): void {
		const value = query[field.tokenKey];
		if (value !== undefined && (field.accept?.(value) ?? true)) {
			where[field.modelKey] = field.convert ? field.convert(value as NonNullable<Token[K]>) : value;
		}
	}

	private resolveRealUserId(ruid: string | number | undefined): string | null {
		if (ruid === undefined || ruid === null) {
			return null;
		}
		const value = String(ruid);
		if (value.length === 0 || value === '0') {
			return null;
		}
		return value;
	}

	private encodeScope(scope?: string | string[]): string {
		if (!scope || (Array.isArray(scope) && scope.length === 0)) {
			return '[]';
		}
		if (Array.isArray(scope)) {
			return encodeStringArray(scope);
		}
		return encodeStringArray(scope.split(/\s+/).filter((entry) => entry.length > 0));
	}

	private toTokenRecord(model: TokenModel): Token {
		const scope = decodeStringArray(model.scope);
		const normalized = this.normalizeToken({
			userId: model.user_id,
			refreshToken: model.refresh,
			accessToken: model.access,
			sessionId: model.session_id ?? undefined,
			expires: model.expires,
			issuedAt: model.issued_at,
			lastSeenAt: model.last_seen_at,
			domain: model.domain,
			fingerprint: model.fingerprint,
			label: model.label,
			browser: model.browser,
			device: model.device,
			ip: model.ip,
			os: model.os,
			clientId: model.client_id ?? undefined,
			scope,
			loginType: model.login_type || undefined,
			refreshTtlSeconds: model.refresh_ttl_seconds ?? undefined,
			ruid: model.real_user_id ?? undefined,
			sessionCookie: model.session_cookie
		});
		if (!model.session_id) {
			delete normalized.sessionId;
		}
		return {
			...normalized,
			scope: normalized.scope ? [...normalized.scope] : undefined
		};
	}
}
