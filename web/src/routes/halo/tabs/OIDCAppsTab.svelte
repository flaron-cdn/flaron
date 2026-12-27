<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertTriangle,
		AppWindow,
		Check,
		ChevronDown,
		ChevronRight,
		Copy,
		Eye,
		EyeOff,
		Info,
		KeyRound,
		Pencil,
		Plus,
		RefreshCw,
		RotateCw,
		ShieldAlert,
		ShieldCheck,
		Trash2,
		Unlink
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DataTable,
		EmptyState,
		FilterableMultiSelect,
		FilterableSelect,
		Modal,
		SlideOver,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SelectOption } from '$lib/components';
	import {
		unwrapList,
		type HaloOIDCClientDTO,
		type HaloOIDCClientRequest,
		type HaloOIDCClientSecretResponse,
		type HaloRealmDTO
	} from '../haloTypes';

	interface Props {
		realms: HaloRealmDTO[];
		selectedRealmId: string;
		boundDomainsByRealm: Record<string, string[]>;
		createSignal: number;
		onSelectRealm: (id: string) => void;
	}

	let { realms, selectedRealmId, boundDomainsByRealm, createSignal, onSelectRealm }: Props =
		$props();

	type OIDCRow = HaloOIDCClientDTO & Record<string, unknown>;

	interface OIDCPreset {
		id: string;
		label: string;
		defaultName: string;
		public: boolean;
		redirectUris: string[];
		postLogoutUris: string[];
		scopes: string[];
		requirePkce: boolean;
		skipConsent: boolean;
	}

	const OIDC_PRESETS: OIDCPreset[] = [
		{
			id: 'web',
			label: 'Generic Web App',
			defaultName: 'Web App',
			public: false,
			redirectUris: ['https://app.example.com/callback'],
			postLogoutUris: ['https://app.example.com/'],
			scopes: ['openid', 'profile', 'email'],
			requirePkce: true,
			skipConsent: false
		},
		{
			id: 'spa',
			label: 'SPA / Mobile Public',
			defaultName: 'Mobile / SPA App',
			public: true,
			redirectUris: ['https://app.example.com/callback'],
			postLogoutUris: ['https://app.example.com/'],
			scopes: ['openid', 'profile', 'email', 'offline_access'],
			requirePkce: true,
			skipConsent: false
		},
		{
			id: 'grafana',
			label: 'Grafana',
			defaultName: 'Grafana',
			public: false,
			redirectUris: ['https://grafana.example.com/login/generic_oauth'],
			postLogoutUris: ['https://grafana.example.com/login'],
			scopes: ['openid', 'profile', 'email', 'roles', 'groups', 'offline_access'],
			requirePkce: true,
			skipConsent: true
		},
		{
			id: 'forgejo',
			label: 'Forgejo / Gitea',
			defaultName: 'Forgejo',
			public: false,
			redirectUris: ['https://git.example.com/user/oauth2/flaron/callback'],
			postLogoutUris: ['https://git.example.com/'],
			scopes: ['openid', 'profile', 'email', 'groups'],
			requirePkce: true,
			skipConsent: true
		},
		{
			id: 'synapse',
			label: 'Matrix Synapse',
			defaultName: 'Matrix Synapse',
			public: false,
			redirectUris: ['https://chat.example.com/_synapse/client/oidc/callback'],
			postLogoutUris: ['https://chat.example.com/'],
			scopes: ['openid', 'profile', 'email'],
			requirePkce: true,
			skipConsent: false
		},
		{
			id: 'nextcloud',
			label: 'Nextcloud',
			defaultName: 'Nextcloud',
			public: false,
			redirectUris: ['https://cloud.example.com/apps/user_oidc/code'],
			postLogoutUris: ['https://cloud.example.com/'],
			scopes: ['openid', 'profile', 'email', 'groups', 'offline_access'],
			requirePkce: true,
			skipConsent: true
		},
		{
			id: 'immich',
			label: 'Immich',
			defaultName: 'Immich',
			public: false,
			redirectUris: [
				'https://photos.example.com/auth/login',
				'https://photos.example.com/user-settings',
				'app.immich:///oauth-callback'
			],
			postLogoutUris: ['https://photos.example.com/'],
			scopes: ['openid', 'profile', 'email', 'offline_access'],
			requirePkce: true,
			skipConsent: true
		}
	];

	const OIDC_SCOPE_OPTIONS: SelectOption[] = [
		{ value: 'openid', label: 'openid', description: 'Required — user subject identifier (sub)' },
		{ value: 'profile', label: 'profile', description: 'Display name, username, locale, and timezone' },
		{ value: 'email', label: 'email', description: 'Email address and verification status' },
		{ value: 'groups', label: 'groups', description: 'Realm group memberships' },
		{ value: 'roles', label: 'roles', description: 'Realm role assignments' },
		{ value: 'offline_access', label: 'offline_access', description: 'Issue rotating refresh tokens' }
	];

	let realm = $derived(realms.find((r) => r.id === selectedRealmId) ?? null);
	let realmAlg = $derived(realm?.jwt_algorithm || 'ES256');
	let realmOptions = $derived<SelectOption[]>(
		realms.map((r) => ({ value: r.id, label: r.display_name, description: r.id }))
	);

	let idTokenAlgOptions = $derived<SelectOption[]>([
		{
			value: '',
			label: `Realm default (${realmAlg})`,
			description: 'Sign ID tokens with the realm primary signing key'
		},
		{ value: 'ES256', label: 'ES256', description: 'ECDSA P-256 (default, fast & compact)' },
		{ value: 'RS256', label: 'RS256', description: 'RSA-2048 (broad OIDC compatibility)' },
		{ value: 'EdDSA', label: 'EdDSA', description: 'Ed25519 (modern Edwards-curve signing)' }
	]);

	// Endpoints strip
	let endpointsOpen = $state(false);
	let boundDomains = $derived(
		realm ? (boundDomainsByRealm[realm.id] ?? realm.bound_domains ?? []) : []
	);
	let rawIssuer = $derived((realm?.jwt_issuer ?? '').trim().replace(/\/+$/, ''));
	let isPlaceholderHost = $derived(!rawIssuer && boundDomains.length === 0);
	let effectiveIssuer = $derived(
		rawIssuer || (boundDomains[0] ? `https://${boundDomains[0]}` : 'https://example.com')
	);
	let endpointOrigin = $derived.by(() => {
		if (boundDomains[0]) return `https://${boundDomains[0]}`;
		try {
			return new URL(effectiveIssuer).origin;
		} catch {
			return effectiveIssuer;
		}
	});
	let providerEndpoints = $derived([
		{ key: 'issuer', label: 'Issuer', value: effectiveIssuer },
		{
			key: 'discovery',
			label: 'Discovery',
			value: `${effectiveIssuer}/.well-known/openid-configuration`
		},
		{ key: 'authorize', label: 'Authorization', value: `${endpointOrigin}/.edge/oidc-authorize` },
		{ key: 'token', label: 'Token', value: `${endpointOrigin}/.edge/oidc-token` },
		{ key: 'userinfo', label: 'UserInfo', value: `${endpointOrigin}/.edge/oidc-userinfo` },
		{ key: 'jwks', label: 'JWKS', value: `${endpointOrigin}/.well-known/jwks.json` }
	]);

	// Data state
	let loading = $state(false);
	let clients = $state<HaloOIDCClientDTO[]>([]);
	let busyId = $state<string | null>(null);
	let copiedKey = $state('');
	let copyTimer: ReturnType<typeof setTimeout> | null = null;

	// One-time secret modal state (plaintext cleared on close, realm switch, or unmount)
	let secretModalOpen = $state(false);
	let revealedClientName = $state('');
	let revealedClientId = $state('');
	let revealedSecret = $state<string | null>(null);
	let secretVisible = $state(false);

	// SlideOver state
	let slideOpen = $state(false);
	let editingApp = $state<HaloOIDCClientDTO | null>(null);
	let saving = $state(false);
	let formError = $state('');
	let activePresetId = $state('');
	let nameTouched = $state(false);
	let scopeNotice = $state('');

	// Essentials
	let formName = $state('');
	let formPublic = $state(false);
	let formRedirectUrisText = $state('');
	let formEnabled = $state(true);
	let formSkipConsent = $state(false);

	// Access Control & Scopes
	let accessSectionOpen = $state(true);
	let formAllowedScopes = $state<string[]>(['openid', 'profile', 'email']);
	let formRequiredRolesText = $state('');
	let formRequiredGroupsText = $state('');

	// Advanced Security & Tokens
	let advancedSectionOpen = $state(false);
	let formClientId = $state('');
	let formRequirePkce = $state(true);
	let formPostLogoutUrisText = $state('');
	let formIdTokenAlg = $state('');
	let formAccessTtl = $state(300);
	let formRefreshTtl = $state(30);

	// Radio refs for arrow-key focus management
	let confRadioEl = $state<HTMLButtonElement | null>(null);
	let pubRadioEl = $state<HTMLButtonElement | null>(null);

	let hasOfflineAccess = $derived(formAllowedScopes.includes('offline_access'));
	let algMismatchWarning = $derived(
		Boolean(formIdTokenAlg) && formIdTokenAlg !== realmAlg
	);
	let clientTypeTransitionHint = $derived.by(() => {
		if (!editingApp || formPublic === editingApp.public) return '';
		return formPublic
			? 'Switching to Public clears the stored client secret and locks PKCE S256 on.'
			: 'Switching to Confidential generates a new client secret shown once after saving.';
	});

	let accessSummary = $derived.by(() => {
		const roleCount = splitLinesOrCommas(formRequiredRolesText).length;
		const groupCount = splitLinesOrCommas(formRequiredGroupsText).length;
		const parts = [`${formAllowedScopes.length} scope${formAllowedScopes.length === 1 ? '' : 's'}`];
		if (roleCount > 0) parts.push(`${roleCount} role${roleCount === 1 ? '' : 's'}`);
		if (groupCount > 0) parts.push(`${groupCount} group${groupCount === 1 ? '' : 's'}`);
		if (roleCount === 0 && groupCount === 0) parts.push('All realm users');
		return parts.join(' · ');
	});

	let advancedSummary = $derived.by(() => {
		const parts = [formRequirePkce || formPublic ? 'PKCE S256' : 'PKCE Optional'];
		parts.push(formIdTokenAlg || `Default (${realmAlg})`);
		parts.push(`${formAccessTtl}s`);
		if (hasOfflineAccess) parts.push(`${formRefreshTtl}d refresh`);
		return parts.join(' · ');
	});

	const columns: ColumnDef<OIDCRow>[] = [
		{
			key: 'name',
			label: 'App',
			sortable: true,
			sortValue: (r) => `${r.name || ''} ${r.client_id || ''}`.toLowerCase()
		},
		{
			key: 'access',
			label: 'Access Policy',
			hideOnMobile: true
		},
		{
			key: 'scopes',
			label: 'Scopes & Features',
			hideOnMobile: true
		},
		{
			key: 'status',
			label: 'Status',
			sortable: true,
			sortValue: (r) => (r.enabled ? 1 : 0)
		},
		{
			key: 'actions',
			label: 'Actions',
			align: 'right'
		}
	];

	const facets: FacetChip<OIDCRow>[] = [
		{ id: 'confidential', label: 'Confidential', predicate: (r) => !r.public },
		{ id: 'public', label: 'Public / SPA', predicate: (r) => Boolean(r.public) },
		{ id: 'disabled', label: 'Disabled', predicate: (r) => !r.enabled }
	];

	let rows = $derived(clients as OIDCRow[]);

	let lastCreateSignal = 0;
	$effect(() => {
		if (createSignal > lastCreateSignal) {
			lastCreateSignal = createSignal;
			if (selectedRealmId) openCreate();
		}
	});

	let loadSeq = 0;
	async function loadClients(realmId: string) {
		if (!realmId) {
			clients = [];
			return;
		}
		const seq = ++loadSeq;
		loading = true;
		try {
			const res = await api.get<unknown>(`/api/v1/halo/realms/${enc(realmId)}/oidc-clients`);
			if (seq !== loadSeq) return;
			clients = unwrapList<HaloOIDCClientDTO>(res, 'clients');
		} catch (err) {
			if (seq !== loadSeq) return;
			clients = [];
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load OIDC applications');
		} finally {
			if (seq === loadSeq) loading = false;
		}
	}

	let prevRealmId = '';
	$effect(() => {
		const rid = selectedRealmId;
		if (rid !== prevRealmId) {
			prevRealmId = rid;
			clearSecretModal();
			loadClients(rid);
		}
	});

	function clearSecretModal() {
		secretModalOpen = false;
		revealedSecret = null;
		revealedClientId = '';
		revealedClientName = '';
		secretVisible = false;
	}

	onDestroy(() => {
		clearSecretModal();
		if (copyTimer) clearTimeout(copyTimer);
	});

	async function copyValue(text: string, key: string, label = 'Copied to clipboard.') {
		try {
			await navigator.clipboard.writeText(text);
			copiedKey = key;
			if (copyTimer) clearTimeout(copyTimer);
			copyTimer = setTimeout(() => {
				if (copiedKey === key) copiedKey = '';
			}, 1500);
			toastStore.success(label);
		} catch {
			toastStore.error('Failed to copy to clipboard.');
		}
	}

	function showSecretIfPresent(res: HaloOIDCClientSecretResponse | null | undefined, fallbackName: string) {
		const secret = res?.client_secret?.trim();
		if (!secret) return;
		revealedClientName = res?.name || fallbackName;
		revealedClientId = res?.client_id || '';
		revealedSecret = secret;
		secretVisible = false;
		secretModalOpen = true;
	}

	function applyPreset(preset: OIDCPreset) {
		activePresetId = preset.id;
		if (!nameTouched || !formName.trim()) {
			formName = preset.defaultName;
		}
		formPublic = preset.public;
		formRedirectUrisText = preset.redirectUris.join('\n');
		formPostLogoutUrisText = preset.postLogoutUris.join('\n');
		formAllowedScopes = [...preset.scopes];
		scopeNotice = '';
		formRequirePkce = preset.public ? true : preset.requirePkce;
		formSkipConsent = preset.skipConsent;
	}

	function selectClientType(isPublic: boolean) {
		formPublic = isPublic;
		if (isPublic) {
			formRequirePkce = true;
		}
	}

	function handleClientTypeKeydown(e: KeyboardEvent, currentIsPublic: boolean) {
		if (
			e.key === 'ArrowRight' ||
			e.key === 'ArrowDown' ||
			e.key === 'ArrowLeft' ||
			e.key === 'ArrowUp'
		) {
			e.preventDefault();
			const nextIsPublic = !currentIsPublic;
			selectClientType(nextIsPublic);
			if (nextIsPublic) pubRadioEl?.focus();
			else confRadioEl?.focus();
		}
	}

	function handleScopesChange(next: string[]) {
		if (!next.includes('openid')) {
			formAllowedScopes = ['openid', ...next];
			scopeNotice = 'The openid scope is required and cannot be removed.';
		} else {
			formAllowedScopes = next;
			scopeNotice = '';
		}
	}

	function openCreate() {
		editingApp = null;
		formError = '';
		activePresetId = '';
		nameTouched = false;
		scopeNotice = '';
		formName = '';
		formPublic = false;
		formRedirectUrisText = '';
		formEnabled = true;
		formSkipConsent = false;
		formAllowedScopes = ['openid', 'profile', 'email'];
		formRequiredRolesText = '';
		formRequiredGroupsText = '';
		formClientId = '';
		formRequirePkce = true;
		formPostLogoutUrisText = '';
		formIdTokenAlg = '';
		formAccessTtl = 300;
		formRefreshTtl = 30;
		accessSectionOpen = true;
		advancedSectionOpen = false;
		slideOpen = true;
	}

	function openEdit(app: HaloOIDCClientDTO) {
		editingApp = app;
		formError = '';
		activePresetId = '';
		nameTouched = true;
		scopeNotice = '';
		formName = app.name || '';
		formPublic = Boolean(app.public);
		formRedirectUrisText = (app.redirect_uris ?? []).join('\n');
		formEnabled = Boolean(app.enabled);
		formSkipConsent = Boolean(app.skip_consent);
		const scopes = app.allowed_scopes?.length ? [...app.allowed_scopes] : ['openid'];
		if (!scopes.includes('openid')) scopes.unshift('openid');
		formAllowedScopes = scopes;
		formRequiredRolesText = (app.required_roles ?? []).join(', ');
		formRequiredGroupsText = (app.required_groups ?? []).join(', ');
		formClientId = app.client_id;
		formRequirePkce = Boolean(app.public || app.require_pkce);
		formPostLogoutUrisText = (app.post_logout_redirect_uris ?? []).join('\n');
		formIdTokenAlg = app.id_token_alg || '';
		formAccessTtl = app.access_token_ttl_seconds || 300;
		formRefreshTtl = app.refresh_token_ttl_days || 30;
		accessSectionOpen = true;
		advancedSectionOpen = false;
		slideOpen = true;
	}

	function parseUriLines(raw: string): string[] {
		return raw
			.split(/\n+/)
			.map((s) => s.trim())
			.filter(Boolean);
	}

	async function handleSave(e: SubmitEvent) {
		e.preventDefault();
		if (!selectedRealmId) return;
		formError = '';

		const cleanName = formName.trim();
		if (!cleanName) {
			formError = 'Application name is required.';
			return;
		}

		const cleanClientId = formClientId.trim().toLowerCase();
		if (!editingApp && cleanClientId && !/^[a-z0-9][a-z0-9_-]{1,63}$/.test(cleanClientId)) {
			formError =
				'Client ID must be 2–64 characters using lowercase letters, digits, underscores, or hyphens.';
			return;
		}

		const redirectUris = parseUriLines(formRedirectUrisText);
		if (redirectUris.length === 0) {
			formError = 'At least one Redirect URI is required.';
			return;
		}
		if (redirectUris.length > 32) {
			formError = 'A maximum of 32 Redirect URIs is allowed.';
			return;
		}
		if (redirectUris.some((u) => u.includes('#'))) {
			formError = 'Redirect URIs must not contain # URL fragments.';
			return;
		}

		const postLogoutUris = parseUriLines(formPostLogoutUrisText);
		if (postLogoutUris.length > 32) {
			formError = 'A maximum of 32 Post-Logout Redirect URIs is allowed.';
			return;
		}
		if (postLogoutUris.some((u) => u.includes('#'))) {
			formError = 'Post-Logout Redirect URIs must not contain # URL fragments.';
			return;
		}

		const scopes = formAllowedScopes.includes('openid')
			? [...formAllowedScopes]
			: ['openid', ...formAllowedScopes];

		const accessTtl = Math.min(86400, Math.max(60, Number(formAccessTtl) || 300));
		const refreshTtl = Math.min(365, Math.max(1, Number(formRefreshTtl) || 30));

		const payload: HaloOIDCClientRequest = {
			name: cleanName,
			enabled: formEnabled,
			public: formPublic,
			redirect_uris: redirectUris,
			post_logout_redirect_uris: postLogoutUris,
			allowed_scopes: scopes,
			required_roles: splitLinesOrCommas(formRequiredRolesText),
			required_groups: splitLinesOrCommas(formRequiredGroupsText),
			require_pkce: formPublic ? true : formRequirePkce,
			skip_consent: formSkipConsent,
			id_token_alg: formIdTokenAlg,
			access_token_ttl_seconds: accessTtl,
			refresh_token_ttl_days: refreshTtl
		};
		if (!editingApp && cleanClientId) {
			payload.client_id = cleanClientId;
		}

		saving = true;
		try {
			let res: HaloOIDCClientSecretResponse;
			if (editingApp) {
				res = await api.put<HaloOIDCClientSecretResponse>(
					`/api/v1/halo/realms/${enc(selectedRealmId)}/oidc-clients/${enc(editingApp.client_id)}`,
					payload
				);
				toastStore.success(`Updated OIDC app "${cleanName}".`);
			} else {
				res = await api.post<HaloOIDCClientSecretResponse>(
					`/api/v1/halo/realms/${enc(selectedRealmId)}/oidc-clients`,
					payload
				);
				toastStore.success(`Created OIDC app "${cleanName}".`);
			}
			slideOpen = false;
			await loadClients(selectedRealmId);
			showSecretIfPresent(res, cleanName);
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to save OIDC application';
		} finally {
			saving = false;
		}
	}

	async function handleRotateSecret(app: HaloOIDCClientDTO) {
		if (!selectedRealmId || app.public) return;
		const ok = await confirmStore.ask({
			title: `Rotate Secret for "${app.name}"?`,
			message:
				'Immediately replaces the stored client secret. Existing integrations using the old secret will fail token exchange until updated.',
			confirmLabel: 'Rotate Secret',
			danger: true
		});
		if (!ok) return;

		busyId = app.client_id;
		try {
			const res = await api.post<HaloOIDCClientSecretResponse>(
				`/api/v1/halo/realms/${enc(selectedRealmId)}/oidc-clients/${enc(app.client_id)}/rotate-secret`,
				{}
			);
			toastStore.success(`Rotated client secret for "${app.name}".`);
			await loadClients(selectedRealmId);
			showSecretIfPresent(res, app.name);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to rotate client secret');
		} finally {
			busyId = null;
		}
	}

	async function handleRevokeTokens(app: HaloOIDCClientDTO) {
		if (!selectedRealmId) return;
		const ok = await confirmStore.ask({
			title: `Revoke Tokens for "${app.name}"?`,
			message:
				'Invalidates all access and refresh tokens previously issued to this application. Users will need to authorize again.',
			confirmLabel: 'Revoke Tokens',
			danger: true
		});
		if (!ok) return;

		busyId = app.client_id;
		try {
			await api.post(
				`/api/v1/halo/realms/${enc(selectedRealmId)}/oidc-clients/${enc(app.client_id)}/revoke`,
				{}
			);
			toastStore.success(`Revoked issued tokens for "${app.name}".`);
			await loadClients(selectedRealmId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke tokens');
		} finally {
			busyId = null;
		}
	}

	async function handleDelete(app: HaloOIDCClientDTO) {
		if (!selectedRealmId) return;
		const ok = await confirmStore.ask({
			title: `Delete OIDC App "${app.name}"?`,
			message: `Permanently removes "${app.client_id}" and breaks sign-in for any integration relying on it. This cannot be undone.`,
			confirmLabel: 'Delete App',
			danger: true
		});
		if (!ok) return;

		busyId = app.client_id;
		try {
			await api.del(
				`/api/v1/halo/realms/${enc(selectedRealmId)}/oidc-clients/${enc(app.client_id)}`
			);
			toastStore.success(`Deleted OIDC app "${app.name}".`);
			await loadClients(selectedRealmId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete OIDC app');
		} finally {
			busyId = null;
		}
	}
</script>

{#if realms.length === 0}
	<div class="card rounded-[5px]! p-6">
		<EmptyState
			title="Create a realm first"
			description="OIDC applications belong to a Halo identity realm. Create a realm to configure OpenID Connect clients and discovery endpoints."
		>
			{#snippet icon()}
				<AppWindow class="h-6 w-6" />
			{/snippet}
		</EmptyState>
	</div>
{:else}
	<div class="space-y-4">
		<!-- Toolbar -->
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div class="w-64 max-w-full">
				<FilterableSelect
					size="sm"
					ariaLabel="Select realm"
					value={selectedRealmId}
					options={realmOptions}
					onchange={(v) => onSelectRealm(v)}
				/>
			</div>
			<button
				type="button"
				class="btn btn-sm btn-secondary rounded-[3px]!"
				disabled={loading}
				onclick={() => loadClients(selectedRealmId)}
			>
				<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
				Refresh
			</button>
		</div>

		<!-- Compact Collapsible OIDC Provider Endpoints Strip -->
		<div class="card rounded-[5px]! overflow-hidden">
			<button
				type="button"
				class="flex w-full items-center justify-between gap-3 px-4 py-2.5 text-left transition-colors hover:bg-[var(--bg-raised)]"
				aria-expanded={endpointsOpen}
				aria-controls="oidc-endpoints-panel"
				onclick={() => (endpointsOpen = !endpointsOpen)}
			>
				<div class="flex min-w-0 items-center gap-2">
					{#if endpointsOpen}
						<ChevronDown class="h-4 w-4 shrink-0" style="color: var(--text-muted);" />
					{:else}
						<ChevronRight class="h-4 w-4 shrink-0" style="color: var(--text-muted);" />
					{/if}
					<span class="text-xs font-semibold" style="color: var(--text-primary);">
						OIDC Provider Endpoints
					</span>
					<span
						class="hidden truncate font-mono text-[11px] sm:inline"
						style="color: var(--text-muted);"
					>
						{effectiveIssuer}
					</span>
					{#if isPlaceholderHost}
						<Badge variant="warning">Placeholder host</Badge>
					{/if}
				</div>
				<span class="shrink-0 text-[11px]" style="color: var(--accent-text);">
					{endpointsOpen ? 'Hide' : 'Show'}
				</span>
			</button>

			{#if endpointsOpen}
				<div
					id="oidc-endpoints-panel"
					class="space-y-3 border-t px-4 py-3"
					style="border-color: var(--border); background: var(--bg-raised);"
				>
					{#if isPlaceholderHost}
						<div
							class="flex items-start gap-2 rounded-[3px] border px-3 py-2 text-xs"
							style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
							role="note"
						>
							<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
							<span>
								<strong>Placeholder host:</strong> This realm has no configured JWT Issuer or bound domain yet. Set a JWT Issuer in <strong>Realms</strong> or bind a site to replace <code class="font-mono">example.com</code>.
							</span>
						</div>
					{/if}

					<div class="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
						{#each providerEndpoints as ep (ep.key)}
							<div
								class="flex items-center justify-between gap-2 rounded-[3px] border px-2.5 py-2"
								style="background: var(--bg-surface); border-color: var(--border);"
							>
								<div class="min-w-0">
									<div
										class="text-[10px] font-semibold uppercase tracking-wider"
										style="color: var(--text-muted);"
									>
										{ep.label}
									</div>
									<div
										class="truncate font-mono text-xs"
										style="color: var(--text-primary);"
										title={ep.value}
									>
										{ep.value}
									</div>
								</div>
								<button
									type="button"
									class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs shrink-0"
									aria-label="Copy {ep.label} URL"
									onclick={() => copyValue(ep.value, `ep-${ep.key}`, `Copied ${ep.label} URL.`)}
								>
									{#if copiedKey === `ep-${ep.key}`}
										<Check class="h-3.5 w-3.5" style="color: var(--success-text);" />
									{:else}
										<Copy class="h-3.5 w-3.5" />
									{/if}
								</button>
							</div>
						{/each}
					</div>
				</div>
			{/if}
		</div>

		<!-- OIDC Clients Table -->
		<DataTable
			{rows}
			{columns}
			{facets}
			rowKey={(r) => r.client_id}
			searchText={(r) =>
				`${r.name} ${r.client_id} ${(r.redirect_uris ?? []).join(' ')} ${(r.required_roles ?? []).join(' ')} ${(r.required_groups ?? []).join(' ')}`}
			searchPlaceholder="Search OIDC apps by name, client ID, or redirect URI…"
			defaultSort="name"
			{loading}
			emptyTitle="No OIDC apps in this realm"
			emptyDescription="Connect Grafana, Forgejo, Nextcloud, Immich, or custom web and mobile apps using OpenID Connect with PKCE."
		>
			{#snippet emptyAction()}
				<button type="button" class="btn btn-primary rounded-[3px]!" onclick={openCreate}>
					<Plus class="h-4 w-4" />
					New OIDC App
				</button>
			{/snippet}

			{#snippet rowSnippet(row)}
				{@const reqRoles = row.required_roles ?? []}
				{@const reqGroups = row.required_groups ?? []}
				<td class="px-4 py-3">
					<div class="flex flex-wrap items-center gap-1.5">
						<span class="font-medium" style="color: var(--text-primary);">{row.name}</span>
						<Badge variant={row.public ? 'warning' : 'primary'}>
							{row.public ? 'Public' : 'Confidential'}
						</Badge>
					</div>
					<div class="mt-1 flex items-center gap-1">
						<code class="font-mono text-xs" style="color: var(--text-muted);">{row.client_id}</code>
						<button
							type="button"
							class="btn btn-sm btn-ghost rounded-[3px]! px-1.5! py-0.5! text-xs"
							aria-label="Copy client ID for {row.name}"
							onclick={() => copyValue(row.client_id, `cid-${row.client_id}`, 'Copied Client ID.')}
						>
							{#if copiedKey === `cid-${row.client_id}`}
								<Check class="h-3 w-3" style="color: var(--success-text);" />
							{:else}
								<Copy class="h-3 w-3" />
							{/if}
						</button>
					</div>
				</td>
				<td class="hidden px-4 py-3 md:table-cell">
					{#if reqRoles.length === 0 && reqGroups.length === 0}
						<span class="text-xs" style="color: var(--text-muted);">All realm users</span>
					{:else}
						<div class="flex flex-wrap gap-1">
							{#each reqRoles as role (role)}
								<Badge variant="primary" mono>role:{role}</Badge>
							{/each}
							{#each reqGroups as group (group)}
								<Badge variant="neutral" mono>group:{group}</Badge>
							{/each}
						</div>
					{/if}
				</td>
				<td class="hidden px-4 py-3 md:table-cell">
					<div class="flex flex-wrap gap-1">
						{#each row.allowed_scopes ?? [] as scope (scope)}
							<Badge variant="neutral" mono>{scope}</Badge>
						{/each}
						{#if row.require_pkce || row.public}
							<Badge variant="success">PKCE</Badge>
						{/if}
						{#if row.skip_consent}
							<Badge variant="warning">Skip Consent</Badge>
						{/if}
						{#if row.id_token_alg}
							<Badge variant="primary" mono>{row.id_token_alg}</Badge>
						{/if}
					</div>
				</td>
				<td class="px-4 py-3">
					{#if row.enabled}
						<Badge variant="success" dot>Enabled</Badge>
					{:else}
						<Badge variant="neutral" dot>Disabled</Badge>
					{/if}
				</td>
				<td class="px-4 py-3 text-right">
					<div class="inline-flex items-center justify-end gap-1">
						<button
							type="button"
							class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
							title="Edit app"
							aria-label="Edit {row.name}"
							onclick={() => openEdit(row)}
						>
							<Pencil class="h-3.5 w-3.5" />
						</button>
						{#if !row.public}
							<button
								type="button"
								class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
								disabled={busyId === row.client_id}
								title="Rotate client secret"
								aria-label="Rotate secret for {row.name}"
								onclick={() => handleRotateSecret(row)}
							>
								<RotateCw class="h-3.5 w-3.5" />
							</button>
						{/if}
						<button
							type="button"
							class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
							disabled={busyId === row.client_id}
							title="Revoke issued tokens"
							aria-label="Revoke tokens for {row.name}"
							onclick={() => handleRevokeTokens(row)}
						>
							<Unlink class="h-3.5 w-3.5" />
						</button>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost rounded-[3px]! px-2! py-1! text-xs"
							disabled={busyId === row.client_id}
							title="Delete app"
							aria-label="Delete {row.name}"
							onclick={() => handleDelete(row)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</div>
				</td>
			{/snippet}
		</DataTable>
	</div>
{/if}

<!-- Create / Edit OIDC App SlideOver -->
<SlideOver
	open={slideOpen}
	title={editingApp ? `Edit OIDC App · ${editingApp.name}` : 'New OIDC Application'}
	subtitle={editingApp
		? `Update redirect URIs, access policy, and token settings for "${editingApp.client_id}".`
		: `Register an OpenID Connect client in realm "${realm?.display_name || selectedRealmId}".`}
	wide
	onClose={() => (slideOpen = false)}
>
	<form id="halo-oidc-form" class="space-y-5" onsubmit={handleSave}>
		{#if formError}
			<div
				class="flex items-start gap-2 rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				<ShieldAlert class="mt-0.5 h-3.5 w-3.5 shrink-0" />
				<span>{formError}</span>
			</div>
		{/if}

		<!-- Quick-Start Preset Bar (Create mode only) -->
		{#if !editingApp}
			<div
				class="space-y-2 rounded-[5px] border p-3"
				style="background: var(--bg-raised); border-color: var(--border);"
			>
				<div class="text-[11px] font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
					Quick-Start Presets
				</div>
				<div class="flex flex-wrap gap-1.5" role="group" aria-label="Application quick-start presets">
					{#each OIDC_PRESETS as preset (preset.id)}
						<button
							type="button"
							class="btn btn-sm rounded-[3px]! px-2! py-1! text-xs {activePresetId === preset.id
								? 'btn-primary'
								: 'btn-secondary'}"
							aria-pressed={activePresetId === preset.id}
							onclick={() => applyPreset(preset)}
						>
							{preset.label}
						</button>
					{/each}
				</div>
				<p class="text-[11px]" style="color: var(--text-muted);">
					Prefills typical redirect URIs and scopes using RFC example hosts. Replace with your own URLs before saving.
				</p>
			</div>
		{/if}

		<!-- Essentials -->
		<div class="space-y-4">
			<div>
				<label class="label" for="oidc-name">Application Name</label>
				<input
					id="oidc-name"
					class="input rounded-[3px]!"
					placeholder="Grafana"
					required
					bind:value={formName}
					oninput={() => (nameTouched = true)}
				/>
			</div>

			<!-- 2-Card Client Type Radiogroup -->
			<div class="space-y-2">
				<span id="oidc-client-type-label" class="label">Client Type</span>
				<div
					role="radiogroup"
					aria-labelledby="oidc-client-type-label"
					class="grid grid-cols-1 gap-2.5 sm:grid-cols-2"
				>
					<button
						bind:this={confRadioEl}
						type="button"
						role="radio"
						aria-checked={!formPublic}
						tabindex={!formPublic ? 0 : -1}
						onclick={() => selectClientType(false)}
						onkeydown={(e) => handleClientTypeKeydown(e, false)}
						class="rounded-[5px] border p-3 text-left transition-colors"
						style={!formPublic
							? 'background: var(--accent-muted); border-color: var(--accent-text); color: var(--text-primary);'
							: 'background: var(--bg-surface); border-color: var(--border); color: var(--text-secondary);'}
					>
						<div class="flex items-center gap-2 text-xs font-semibold">
							<KeyRound class="h-3.5 w-3.5 shrink-0" />
							<span>Confidential</span>
						</div>
						<p class="mt-1 text-[11px] leading-relaxed" style="color: var(--text-muted);">
							Server-side web apps that securely store a client secret (e.g. Grafana, Nextcloud, Forgejo).
						</p>
					</button>

					<button
						bind:this={pubRadioEl}
						type="button"
						role="radio"
						aria-checked={formPublic}
						tabindex={formPublic ? 0 : -1}
						onclick={() => selectClientType(true)}
						onkeydown={(e) => handleClientTypeKeydown(e, true)}
						class="rounded-[5px] border p-3 text-left transition-colors"
						style={formPublic
							? 'background: var(--accent-muted); border-color: var(--accent-text); color: var(--text-primary);'
							: 'background: var(--bg-surface); border-color: var(--border); color: var(--text-secondary);'}
					>
						<div class="flex items-center gap-2 text-xs font-semibold">
							<ShieldCheck class="h-3.5 w-3.5 shrink-0" />
							<span>Public / SPA</span>
						</div>
						<p class="mt-1 text-[11px] leading-relaxed" style="color: var(--text-muted);">
							Browser SPAs, native, or mobile apps with no client secret. PKCE S256 is always enforced.
						</p>
					</button>
				</div>

				{#if clientTypeTransitionHint}
					<div
						class="flex items-start gap-2 rounded-[3px] border px-3 py-2 text-xs"
						style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
						role="note"
					>
						<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
						<span>{clientTypeTransitionHint}</span>
					</div>
				{/if}
			</div>

			<div>
				<label class="label" for="oidc-redirect-uris">Redirect URIs</label>
				<textarea
					id="oidc-redirect-uris"
					class="textarea rounded-[3px]! font-mono text-xs"
					rows="3"
					placeholder="https://app.example.com/callback"
					required
					bind:value={formRedirectUrisText}
				></textarea>
				<p class="field-hint">
					One exact URI per line (max 32). Supports <code class="font-mono">https://</code>, loopback <code class="font-mono">http://</code>, <code class="font-mono">.onion</code>, or native schemes like <code class="font-mono">app.immich://</code>. No <code class="font-mono">#</code> fragments.
				</p>
			</div>

			<div class="grid grid-cols-1 gap-3 rounded-[5px] border p-3.5 sm:grid-cols-2" style="border-color: var(--border);">
				<ToggleSwitch
					id="oidc-enabled"
					compact
					label="Enabled"
					description="Allow new authorizations and token exchanges."
					bind:checked={formEnabled}
				/>
				<ToggleSwitch
					id="oidc-skip-consent"
					compact
					label="Skip Consent"
					description="Recommended for trusted first-party apps."
					bind:checked={formSkipConsent}
				/>
			</div>
		</div>

		<!-- Access Control & Scopes (Open by default) -->
		<CollapsibleSection
			title="Access Control & Scopes"
			subtitle="Limit which scopes this app may request and restrict sign-in by role or group."
			summary={accessSummary}
			bind:open={accessSectionOpen}
		>
			<div class="space-y-4">
				<div>
					<label class="label" for="oidc-scopes">Allowed Scopes</label>
					<FilterableMultiSelect
						id="oidc-scopes"
						ariaLabel="Allowed OIDC scopes"
						mono
						options={OIDC_SCOPE_OPTIONS}
						selected={formAllowedScopes}
						placeholder="Select allowed scopes…"
						onchange={handleScopesChange}
					/>
					{#if scopeNotice}
						<p class="field-hint" role="note" style="color: var(--warning-text);">{scopeNotice}</p>
					{:else}
						<p class="field-hint">
							<code class="font-mono">openid</code> is always required. Include <code class="font-mono">offline_access</code> to issue refresh tokens.
						</p>
					{/if}
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="oidc-roles">Required Roles</label>
						<input
							id="oidc-roles"
							class="input rounded-[3px]! font-mono text-xs"
							placeholder="admin, viewer"
							bind:value={formRequiredRolesText}
						/>
						<p class="field-hint">Comma-separated. Blank allows any realm user.</p>
					</div>
					<div>
						<label class="label" for="oidc-groups">Required Groups</label>
						<input
							id="oidc-groups"
							class="input rounded-[3px]! font-mono text-xs"
							placeholder="ops, engineering"
							bind:value={formRequiredGroupsText}
						/>
						<p class="field-hint">Comma-separated. Denied users see a generic 403 page.</p>
					</div>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Advanced Security & Tokens (Collapsed by default) -->
		<CollapsibleSection
			title="Advanced Security & Tokens"
			subtitle="Custom client ID, PKCE enforcement, logout redirects, signing algorithm, and token lifetimes."
			summary={advancedSummary}
			bind:open={advancedSectionOpen}
		>
			<div class="space-y-4">
				<div>
					<label class="label" for="oidc-client-id">Client ID</label>
					<input
						id="oidc-client-id"
						class="input rounded-[3px]! font-mono text-xs"
						placeholder="Auto-generated (halo_…)"
						disabled={Boolean(editingApp)}
						bind:value={formClientId}
					/>
					<p class="field-hint">
						{editingApp
							? 'Immutable client identifier.'
							: 'Optional slug (2–64 lowercase letters, digits, _ or -). Leave blank to auto-generate.'}
					</p>
				</div>

				<div class="rounded-[5px] border p-3" style="border-color: var(--border);">
					<ToggleSwitch
						id="oidc-pkce"
						compact
						label="Require PKCE (S256)"
						description={formPublic
							? 'Locked on for Public / SPA clients to protect authorization codes.'
							: 'Require code_challenge_method=S256 during authorization and token exchange.'}
						disabled={formPublic}
						checked={formPublic ? true : formRequirePkce}
						onchange={(v) => {
							if (!formPublic) formRequirePkce = v;
						}}
					/>
				</div>

				<div>
					<label class="label" for="oidc-post-logout">Post-Logout Redirect URIs</label>
					<textarea
						id="oidc-post-logout"
						class="textarea rounded-[3px]! font-mono text-xs"
						rows="2"
						placeholder="https://app.example.com/"
						bind:value={formPostLogoutUrisText}
					></textarea>
					<p class="field-hint">Optional exact URIs allowed for RP-initiated logout (max 32, no # fragments).</p>
				</div>

				<div class="space-y-2">
					<label class="label" for="oidc-alg">ID Token Signing Algorithm Override</label>
					<FilterableSelect
						id="oidc-alg"
						value={formIdTokenAlg}
						options={idTokenAlgOptions}
						onchange={(v) => (formIdTokenAlg = v)}
					/>
					{#if algMismatchWarning}
						<div
							class="flex items-start gap-2 rounded-[3px] border px-3 py-2 text-xs"
							style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
							role="note"
						>
							<Info class="mt-0.5 h-3.5 w-3.5 shrink-0" />
							<span>
								Override <code class="font-mono">{formIdTokenAlg}</code> differs from the realm default (<code class="font-mono">{realmAlg}</code>). Ensure an active <code class="font-mono">{formIdTokenAlg}</code> key exists under <strong>Signing Keys &amp; JWKS</strong> or token signing will fail.
							</span>
						</div>
					{/if}
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="oidc-access-ttl">Access / ID Token TTL (seconds)</label>
						<input
							id="oidc-access-ttl"
							type="number"
							min="60"
							max="86400"
							class="input rounded-[3px]! font-mono text-xs"
							bind:value={formAccessTtl}
						/>
						<p class="field-hint">Range: 60–86400 seconds (default 300).</p>
					</div>
					<div>
						<label class="label" for="oidc-refresh-ttl">Refresh Token TTL (days)</label>
						<input
							id="oidc-refresh-ttl"
							type="number"
							min="1"
							max="365"
							class="input rounded-[3px]! font-mono text-xs"
							disabled={!hasOfflineAccess}
							bind:value={formRefreshTtl}
						/>
						<p class="field-hint">
							{hasOfflineAccess
								? 'Range: 1–365 days (default 30).'
								: 'Enable offline_access scope to issue refresh tokens.'}
						</p>
					</div>
				</div>
			</div>
		</CollapsibleSection>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary rounded-[3px]!" onclick={() => (slideOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="halo-oidc-form" class="btn btn-primary rounded-[3px]!" disabled={saving}>
			<AppWindow class="h-4 w-4" />
			{saving ? 'Saving…' : editingApp ? 'Save App' : 'Create App'}
		</button>
	{/snippet}
</SlideOver>

<!-- One-Time Client Secret Reveal Modal -->
<Modal
	open={secretModalOpen && Boolean(revealedSecret)}
	title="Copy Client Secret Now"
	subtitle={revealedClientName
		? `Generated credentials for "${revealedClientName}".`
		: 'Generated OIDC client credentials.'}
	size="md"
	onClose={clearSecretModal}
>
	<div class="space-y-4">
		<div
			class="flex items-start gap-2 rounded-[5px] border px-3 py-2.5 text-xs"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			role="alert"
		>
			<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
			<span>
				This client secret is shown <strong>only once</strong> and is stored as a one-way hash. Copy it now before closing this dialog.
			</span>
		</div>

		{#if revealedClientId}
			<div>
				<label class="label" for="reveal-client-id">Client ID</label>
				<div class="flex items-center gap-2">
					<input
						id="reveal-client-id"
						class="input rounded-[3px]! font-mono text-xs"
						readonly
						value={revealedClientId}
					/>
					<button
						type="button"
						class="btn btn-sm btn-secondary rounded-[3px]! shrink-0"
						aria-label="Copy Client ID"
						onclick={() => copyValue(revealedClientId, 'reveal-cid', 'Copied Client ID.')}
					>
						{#if copiedKey === 'reveal-cid'}
							<Check class="h-3.5 w-3.5" style="color: var(--success-text);" />
							Copied
						{:else}
							<Copy class="h-3.5 w-3.5" />
							Copy
						{/if}
					</button>
				</div>
			</div>
		{/if}

		<div>
			<label class="label" for="reveal-client-secret">Client Secret</label>
			<div class="flex items-center gap-2">
				<input
					id="reveal-client-secret"
					type={secretVisible ? 'text' : 'password'}
					class="input rounded-[3px]! font-mono text-xs"
					readonly
					value={revealedSecret ?? ''}
				/>
				<button
					type="button"
					class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs shrink-0"
					aria-label={secretVisible ? 'Hide client secret' : 'Show client secret'}
					onclick={() => (secretVisible = !secretVisible)}
				>
					{#if secretVisible}
						<EyeOff class="h-4 w-4" />
					{:else}
						<Eye class="h-4 w-4" />
					{/if}
				</button>
				<button
					type="button"
					class="btn btn-sm btn-primary rounded-[3px]! shrink-0"
					aria-label="Copy Client Secret"
					onclick={() =>
						revealedSecret &&
						copyValue(revealedSecret, 'reveal-secret', 'Copied Client Secret.')}
				>
					{#if copiedKey === 'reveal-secret'}
						<Check class="h-3.5 w-3.5" />
						Copied
					{:else}
						<Copy class="h-3.5 w-3.5" />
						Copy
					{/if}
				</button>
			</div>
		</div>
	</div>

	{#snippet footer()}
		<button type="button" class="btn btn-primary rounded-[3px]!" onclick={clearSecretModal}>
			I have copied this secret
		</button>
	{/snippet}
</Modal>
