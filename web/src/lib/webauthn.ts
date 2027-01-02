// Zero-dependency WebAuthn base64url & browser credential helpers.

export function isWebAuthnSupported(): boolean {
	return (
		typeof window !== 'undefined' &&
		typeof window.PublicKeyCredential !== 'undefined' &&
		typeof navigator !== 'undefined' &&
		typeof navigator.credentials !== 'undefined'
	);
}

export function base64urlToArrayBuffer(input: string): ArrayBuffer {
	const padded = input.replace(/-/g, '+').replace(/_/g, '/');
	const padLen = (4 - (padded.length % 4)) % 4;
	const binary = atob(padded + '='.repeat(padLen));
	const bytes = new Uint8Array(binary.length);
	for (let i = 0; i < binary.length; i++) {
		bytes[i] = binary.charCodeAt(i);
	}
	return bytes.buffer;
}

export function arrayBufferToBase64url(buf: ArrayBuffer | ArrayBufferView): string {
	const bytes =
		buf instanceof ArrayBuffer
			? new Uint8Array(buf)
			: new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
	let binary = '';
	for (let i = 0; i < bytes.length; i++) {
		binary += String.fromCharCode(bytes[i]);
	}
	return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function formatWebAuthnError(err: unknown, action: 'register' | 'sign in'): string {
	if (err instanceof DOMException) {
		if (err.name === 'NotAllowedError' || err.name === 'AbortError') {
			return action === 'register'
				? 'Passkey registration was cancelled or timed out.'
				: 'Passkey sign-in was cancelled or timed out.';
		}
		if (err.name === 'InvalidStateError') {
			return 'This passkey is already registered on this account.';
		}
		if (err.name === 'SecurityError') {
			return 'Passkeys require a valid HTTPS hostname matching Admin Host.';
		}
		if (err.name === 'NotSupportedError') {
			return 'This browser or device does not support the requested passkey algorithm.';
		}
	}
	if (err instanceof Error && err.message) {
		return err.message;
	}
	return action === 'register' ? 'Passkey registration failed.' : 'Passkey authentication failed.';
}

export async function createPasskeyCredential(
	optionsJson: Record<string, unknown>
): Promise<Record<string, unknown>> {
	if (!isWebAuthnSupported()) {
		throw new Error('Passkeys are not supported in this browser or require HTTPS.');
	}
	const rawPK = (
		optionsJson.publicKey && typeof optionsJson.publicKey === 'object'
			? optionsJson.publicKey
			: optionsJson
	) as Record<string, unknown>;

	const userObj = rawPK.user as Record<string, unknown>;
	const excludeList = Array.isArray(rawPK.excludeCredentials)
		? rawPK.excludeCredentials.map((item) => {
				const c = item as Record<string, unknown>;
				return {
					...c,
					id: base64urlToArrayBuffer(String(c.id))
				};
			})
		: undefined;

	const publicKey: PublicKeyCredentialCreationOptions = {
		...(rawPK as unknown as PublicKeyCredentialCreationOptions),
		challenge: base64urlToArrayBuffer(String(rawPK.challenge)),
		user: {
			...(userObj as unknown as PublicKeyCredentialUserEntity),
			id: base64urlToArrayBuffer(String(userObj.id))
		},
		excludeCredentials: excludeList as PublicKeyCredentialDescriptor[] | undefined
	};

	let cred: Credential | null;
	try {
		cred = await navigator.credentials.create({ publicKey });
	} catch (err) {
		throw new Error(formatWebAuthnError(err, 'register'));
	}
	if (!cred || cred.type !== 'public-key') {
		throw new Error('No passkey credential was returned by the browser.');
	}

	const pkCred = cred as PublicKeyCredential;
	const resp = pkCred.response as AuthenticatorAttestationResponse;
	const transports =
		typeof resp.getTransports === 'function' ? resp.getTransports() : undefined;

	return {
		id: pkCred.id,
		rawId: arrayBufferToBase64url(pkCred.rawId),
		type: pkCred.type,
		authenticatorAttachment: pkCred.authenticatorAttachment ?? undefined,
		response: {
			clientDataJSON: arrayBufferToBase64url(resp.clientDataJSON),
			attestationObject: arrayBufferToBase64url(resp.attestationObject),
			...(transports && transports.length > 0 ? { transports } : {})
		},
		clientExtensionResults: pkCred.getClientExtensionResults?.() ?? {}
	};
}

export async function getPasskeyAssertion(
	optionsJson: Record<string, unknown>
): Promise<Record<string, unknown>> {
	if (!isWebAuthnSupported()) {
		throw new Error('Passkeys are not supported in this browser or require HTTPS.');
	}
	const rawPK = (
		optionsJson.publicKey && typeof optionsJson.publicKey === 'object'
			? optionsJson.publicKey
			: optionsJson
	) as Record<string, unknown>;

	const allowList = Array.isArray(rawPK.allowCredentials)
		? rawPK.allowCredentials.map((item) => {
				const c = item as Record<string, unknown>;
				return {
					...c,
					id: base64urlToArrayBuffer(String(c.id))
				};
			})
		: undefined;

	const publicKey: PublicKeyCredentialRequestOptions = {
		...(rawPK as unknown as PublicKeyCredentialRequestOptions),
		challenge: base64urlToArrayBuffer(String(rawPK.challenge)),
		allowCredentials: allowList as PublicKeyCredentialDescriptor[] | undefined
	};

	let cred: Credential | null;
	try {
		cred = await navigator.credentials.get({ publicKey });
	} catch (err) {
		throw new Error(formatWebAuthnError(err, 'sign in'));
	}
	if (!cred || cred.type !== 'public-key') {
		throw new Error('No passkey assertion was returned by the browser.');
	}

	const pkCred = cred as PublicKeyCredential;
	const resp = pkCred.response as AuthenticatorAssertionResponse;

	return {
		id: pkCred.id,
		rawId: arrayBufferToBase64url(pkCred.rawId),
		type: pkCred.type,
		authenticatorAttachment: pkCred.authenticatorAttachment ?? undefined,
		response: {
			clientDataJSON: arrayBufferToBase64url(resp.clientDataJSON),
			authenticatorData: arrayBufferToBase64url(resp.authenticatorData),
			signature: arrayBufferToBase64url(resp.signature),
			userHandle: resp.userHandle ? arrayBufferToBase64url(resp.userHandle) : undefined
		},
		clientExtensionResults: pkCred.getClientExtensionResults?.() ?? {}
	};
}
