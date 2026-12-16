import { goto } from '$app/navigation';
import { browser } from '$app/environment';

export class ApiError extends Error {
	status: number;
	body: unknown;

	constructor(status: number, message: string, body?: unknown) {
		super(message);
		this.name = 'ApiError';
		this.status = status;
		this.body = body;
	}
}

export interface RequestOptions {
	method?: string;
	body?: unknown;
	rawBody?: BodyInit;
	headers?: Record<string, string>;
	redirectOn401?: boolean;
	signal?: AbortSignal;
}

export async function apiRequest<T = unknown>(path: string, opts: RequestOptions = {}): Promise<T> {
	const method = opts.method ?? 'GET';
	const headers: Record<string, string> = {
		'X-Flaron-Admin': '1',
		Accept: 'application/json',
		...(opts.headers ?? {})
	};

	let body: BodyInit | undefined = opts.rawBody;
	if (body === undefined && opts.body !== undefined) {
		headers['Content-Type'] = headers['Content-Type'] ?? 'application/json';
		body = JSON.stringify(opts.body);
	}

	const resp = await fetch(path, {
		method,
		headers,
		body,
		credentials: 'same-origin',
		signal: opts.signal
	});

	if (resp.status === 401 && opts.redirectOn401 !== false && browser) {
		if (window.location.pathname !== '/login') {
			goto('/login');
		}
		throw new ApiError(401, 'Authentication required');
	}

	if (resp.status === 204) {
		return undefined as T;
	}

	const contentType = resp.headers.get('content-type') || '';
	const isJSON = contentType.includes('application/json');
	const parsed = isJSON ? await resp.json().catch(() => null) : await resp.text().catch(() => '');

	if (!resp.ok) {
		const msg =
			(parsed && typeof parsed === 'object' && 'error' in parsed && typeof (parsed as { error?: unknown }).error === 'string'
				? (parsed as { error: string }).error
				: typeof parsed === 'string' && parsed.trim()
					? parsed.trim()
					: `Request failed (${resp.status})`);
		throw new ApiError(resp.status, msg, parsed);
	}

	return parsed as T;
}

export const api = {
	get: <T>(path: string, opts?: Omit<RequestOptions, 'method' | 'body'>) =>
		apiRequest<T>(path, { ...opts, method: 'GET' }),
	post: <T>(path: string, body?: unknown, opts?: Omit<RequestOptions, 'method' | 'body'>) =>
		apiRequest<T>(path, { ...opts, method: 'POST', body }),
	put: <T>(path: string, body?: unknown, opts?: Omit<RequestOptions, 'method' | 'body'>) =>
		apiRequest<T>(path, { ...opts, method: 'PUT', body }),
	patch: <T>(path: string, body?: unknown, opts?: Omit<RequestOptions, 'method' | 'body'>) =>
		apiRequest<T>(path, { ...opts, method: 'PATCH', body }),
	del: <T = void>(path: string, opts?: Omit<RequestOptions, 'method' | 'body'>) =>
		apiRequest<T>(path, { ...opts, method: 'DELETE' }),
	upload: <T>(path: string, rawBody: BodyInit, method: 'POST' | 'PUT' = 'POST', headers?: Record<string, string>) =>
		apiRequest<T>(path, { method, rawBody, headers })
};

export function enc(segment: string): string {
	return encodeURIComponent(segment);
}
