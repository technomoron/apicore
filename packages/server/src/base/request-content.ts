// Use the same UTF-16 ordering in Node and browsers.
function compareText(left: string, right: string): number {
	return left < right ? -1 : left > right ? 1 : 0;
}

// Sort object keys recursively and omit credential fields only at the root.
function stableJson(value: unknown, excludedNames?: ReadonlySet<string>): string {
	if (value === null || typeof value !== 'object') return JSON.stringify(value);
	if (Array.isArray(value)) return `[${value.map((entry) => stableJson(entry)).join(',')}]`;
	const fields = Object.entries(value)
		.filter(([key]) => !excludedNames?.has(key))
		.sort(([left], [right]) => compareText(left, right))
		.map(([key, entry]) => `${JSON.stringify(key)}:${stableJson(entry)}`);
	return `{${fields.join(',')}}`;
}

// Preserve the existing query and form encoding, including repeated fields.
function canonicalParameters(params: URLSearchParams, excludedNames: ReadonlySet<string>): string {
	const entries = [...params.entries()].filter(([name]) => !excludedNames.has(name));
	entries.sort(
		([leftKey, leftValue], [rightKey, rightValue]) =>
			compareText(leftKey, rightKey) || compareText(leftValue, rightValue)
	);
	return new URLSearchParams(entries).toString();
}

// Distinguish JSON from URL-encoded fields and an absent body.
function canonicalBody(body: unknown, excludedNames: ReadonlySet<string>): string {
	if (body === undefined || body === '') return '';
	if (body instanceof URLSearchParams) return canonicalParameters(body, excludedNames);
	if (typeof body === 'string') {
		const encoded = body;
		try {
			body = JSON.parse(encoded) as unknown;
		} catch {
			return canonicalParameters(new URLSearchParams(encoded), excludedNames);
		}
	}
	return 'json:' + stableJson(body, excludedNames);
}

// Keep the query and body in separate sections of the signed request.
export function canonicalSections(url: URL, body: unknown, excludedNames: ReadonlySet<string>) {
	return {
		query: canonicalParameters(url.searchParams, excludedNames),
		body: canonicalBody(body, excludedNames)
	};
}

const FORM_TYPE = 'application/x-www-form-urlencoded';
const JSON_TYPE = 'application/json';

// Report whether a string body can carry JSON credential fields.
function parsesAsJson(text: string): boolean {
	try {
		JSON.parse(text);
		return true;
	} catch {
		return false;
	}
}

// Prepare the body for credential fields. Content-Type controls decoding only.
export function signingBody(body: BodyInit | null | undefined, headers: Headers, addFields: boolean) {
	let type = headers.get('content-type')?.split(';')[0].trim().toLowerCase();
	if (addFields && !type && (body == null || typeof body === 'string')) {
		// Credential fields need a body type the receiver decodes.
		type = typeof body === 'string' && body !== '' && !parsesAsJson(body) ? FORM_TYPE : JSON_TYPE;
		headers.set('content-type', type);
	}
	if (type === FORM_TYPE && (typeof body === 'string' || (addFields && body == null))) {
		body = new URLSearchParams(body ?? '');
	} else if (addFields && !body) {
		body = '{}';
	}
	return body;
}
