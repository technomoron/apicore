/** Longest stored length of each session metadata field, matching the Sequelize column widths. */
export const TOKEN_METADATA_MAX_LENGTH = {
	domain: 64,
	fingerprint: 64,
	label: 128,
	browser: 64,
	device: 64,
	ip: 45,
	os: 64,
	loginType: 64
} as const;

// Cut a value to at most max code points so it fits a bounded column.
export function clipTokenMetadata<T extends string | undefined>(value: T, max: number): T {
	if (value === undefined || value.length <= max) {
		return value;
	}
	return Array.from(value).slice(0, max).join('') as T;
}
