<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Plus,
		Trash2,
		Key,
		Save,
		Lock,
		KeyRound,
		Users,
		ExternalLink,
		ArrowUp,
		ArrowDown,
		ShieldCheck
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DirtyGuard,
		EmptyState,
		FilterableMultiSelect,
		FilterableSelect,
		Modal,
		ToggleSwitch
	} from '$lib/components';
	import type { SelectOption } from '$lib/components';
	import {
		unwrapList,
		type HaloDomainConfigDTO,
		type HaloDomainMode,
		type HaloRealmDTO
	} from '../../../halo/haloTypes';

	interface Props {
		domainName: string;
		onDirtyChange?: (dirty: boolean) => void;
		onStatusChange?: (enabled: boolean) => void;
	}

	interface EditablePathRule {
		_id: number;
		path_prefix: string;
		methods: string[];
		requiredRolesText: string;
		require_mfa: boolean;
	}

	const HTTP_METHOD_OPTIONS: SelectOption[] = [
		{ value: 'GET', label: 'GET' },
		{ value: 'POST', label: 'POST' },
		{ value: 'PUT', label: 'PUT' },
		{ value: 'PATCH', label: 'PATCH' },
		{ value: 'DELETE', label: 'DELETE' }
	];

	let { domainName, onDirtyChange, onStatusChange }: Props = $props();

	let loading = $state(true);
	let saving = $state(false);
	let realms = $state<HaloRealmDTO[]>([]);

	// Mode selector: Connected Realm vs Legacy Local Users
	let bindingMode = $state<'realm' | 'legacy'>('realm');
	let enabled = $state(false);

	// Connected Realm fields
	let realmId = $state('');
	let accessMode = $state<HaloDomainMode>('gate');
	let exposeRootRoutes = $state(false);
	let loginPath = $state('/login');
	let logoutPath = $state('/logout');
	let registerPath = $state('/register');
	let accountPath = $state('/account');
	let nextRuleId = 1;
	let protectedRules = $state<EditablePathRule[]>([]);
	let allowOnionHttp = $state(false);

	// Shared / Legacy fields
	let users = $state<string[]>([]);
	let excludePrefixesText = $state('');
	let cookieName = $state('');
	let sessionTTLDays = $state(7);
	let initialSnap = $state('');
	let advancedOpen = $state(false);

	// Legacy inline user forms
	let newUsername = $state('');
	let newPassword = $state('');
	let addingUser = $state(false);
	let pwTarget = $state('');
	let pwValue = $state('');
	let pwSaving = $state(false);

	let realmOptions = $derived.by<SelectOption[]>(() => {
		const opts: SelectOption[] = realms.map((r) => ({
			value: r.id,
			label: r.display_name,
			description: `${r.id}${r.cookie_domain ? ` · SSO ${r.cookie_domain}` : ''}`
		}));
		if (realmId && !opts.some((o) => o.value === realmId)) {
			opts.unshift({
				value: realmId,
				label: realmId,
				description: 'Currently attached realm'
			});
		}
		return opts;
	});

	function buildPayload() {
		const rules = protectedRules
			.filter((r) => r.path_prefix.trim() !== '')
			.map((r) => ({
				path_prefix: r.path_prefix.trim(),
				methods: r.methods,
				required_roles: splitLinesOrCommas(r.requiredRolesText),
				require_mfa: r.require_mfa
			}));

		if (bindingMode === 'realm') {
			return {
				enabled,
				realm_id: realmId.trim(),
				mode: accessMode,
				expose_root_routes: exposeRootRoutes,
				login_path: exposeRootRoutes ? loginPath.trim() || '/login' : '',
				logout_path: exposeRootRoutes ? logoutPath.trim() || '/logout' : '',
				register_path: exposeRootRoutes ? registerPath.trim() || '/register' : '',
				account_path: exposeRootRoutes ? accountPath.trim() || '/account' : '',
				protected_rules: rules,
				exclude_path_prefixes: splitLinesOrCommas(excludePrefixesText),
				allow_onion_http: allowOnionHttp
			};
		}

		return {
			enabled,
			realm_id: '',
			exclude_path_prefixes: splitLinesOrCommas(excludePrefixesText),
			cookie_name: cookieName.trim(),
			session_ttl_days: Number(sessionTTLDays) || 7
		};
	}

	function snap(): string {
		return JSON.stringify({
			bindingMode,
			payload: buildPayload()
		});
	}

	function apply(cfg: HaloDomainConfigDTO | null) {
		enabled = Boolean(cfg?.enabled);
		users = cfg?.users ?? [];
		excludePrefixesText = joinLines(cfg?.exclude_path_prefixes);
		cookieName = cfg?.cookie_name ?? '';
		sessionTTLDays = cfg?.session_ttl_days ?? 7;

		realmId = cfg?.realm_id ?? '';
		accessMode = cfg?.mode === 'passthrough' ? 'passthrough' : 'gate';
		exposeRootRoutes = Boolean(cfg?.expose_root_routes);
		loginPath = cfg?.login_path || '/login';
		logoutPath = cfg?.logout_path || '/logout';
		registerPath = cfg?.register_path || '/register';
		accountPath = cfg?.account_path || '/account';
		protectedRules = (cfg?.protected_rules ?? []).map((r) => ({
			_id: nextRuleId++,
			path_prefix: r.path_prefix || '',
			methods: [...(r.methods ?? [])],
			requiredRolesText: (r.required_roles ?? []).join(', '),
			require_mfa: Boolean(r.require_mfa)
		}));
		allowOnionHttp = Boolean(cfg?.allow_onion_http);

		if (realmId) {
			bindingMode = 'realm';
		} else if (users.length > 0) {
			bindingMode = 'legacy';
		} else {
			bindingMode = 'realm';
		}

		initialSnap = snap();
		onStatusChange?.(enabled);
	}

	async function load() {
		loading = true;
		try {
			const [cfgRes, realmRes] = await Promise.all([
				api.get<HaloDomainConfigDTO>(`/api/v1/domains/${enc(domainName)}/halo`).catch((err) => {
					if (err instanceof ApiError && err.status === 404) return null;
					throw err;
				}),
				authStore.isAdmin
					? api.get<unknown>('/api/v1/halo/realms').catch(() => [])
					: Promise.resolve([])
			]);
			realms = unwrapList<HaloRealmDTO>(realmRes, 'realms');
			apply(cfgRes);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load Halo config.');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		load();
	});

	let dirty = $derived(!loading && initialSnap !== '' && snap() !== initialSnap);
	$effect(() => {
		onDirtyChange?.(dirty);
	});

	let sessionSummary = $derived.by(() => {
		const ex = splitLinesOrCommas(excludePrefixesText).length;
		if (bindingMode === 'realm') {
			const parts: string[] = [];
			if (accessMode === 'gate') parts.push(`${ex} excluded path${ex === 1 ? '' : 's'}`);
			if (allowOnionHttp) parts.push('.onion HTTP cookies on');
			return parts.length > 0 ? parts.join(' · ') : 'Standard defaults';
		}
		return `Session ${sessionTTLDays}d · ${ex} excluded path${ex === 1 ? '' : 's'}${cookieName.trim() ? ` · ${cookieName.trim()}` : ''}`;
	});

	function addPathRule() {
		protectedRules = [
			...protectedRules,
			{
				_id: nextRuleId++,
				path_prefix: '/admin',
				methods: [],
				requiredRolesText: '',
				require_mfa: false
			}
		];
	}

	function removePathRule(id: number) {
		protectedRules = protectedRules.filter((r) => r._id !== id);
	}

	function movePathRule(index: number, delta: -1 | 1) {
		const target = index + delta;
		if (target < 0 || target >= protectedRules.length) return;
		const copy = [...protectedRules];
		const [item] = copy.splice(index, 1);
		copy.splice(target, 0, item);
		protectedRules = copy;
	}

	async function saveConfig() {
		if (bindingMode === 'realm') {
			if (enabled && !realmId.trim()) {
				toastStore.error('Select a Realm before enabling Halo on this site.');
				return;
			}
		} else {
			if (enabled && users.length === 0) {
				toastStore.error('Add at least one authorized user below before enabling the login gate.');
				return;
			}
		}

		saving = true;
		try {
			const updated = await api.put<HaloDomainConfigDTO>(
				`/api/v1/domains/${enc(domainName)}/halo`,
				buildPayload()
			);
			apply(updated);
			toastStore.success('Identity & Login Gate (Halo) settings saved.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save Halo settings.');
		} finally {
			saving = false;
		}
	}

	async function addUser(e: SubmitEvent) {
		e.preventDefault();
		const u = newUsername.trim();
		if (!u || !newPassword) return;
		addingUser = true;
		try {
			await api.post(`/api/v1/domains/${enc(domainName)}/halo/users`, {
				username: u,
				password: newPassword
			});
			newUsername = '';
			newPassword = '';
			toastStore.success(`Added authorized user ${u}.`);
			await load();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to add user.');
		} finally {
			addingUser = false;
		}
	}

	async function removeUser(username: string) {
		const ok = await confirmStore.ask({
			title: 'Remove Authorized User',
			message: `Revoke site login access for "${username}" on ${domainName}?`,
			confirmLabel: 'Remove User',
			danger: true
		});
		if (!ok) return;
		try {
			await api.del(`/api/v1/domains/${enc(domainName)}/halo/users/${enc(username)}`);
			toastStore.success(`Removed user ${username}.`);
			await load();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to remove user.');
		}
	}

	async function updateUserPassword(e: SubmitEvent) {
		e.preventDefault();
		if (!pwTarget || !pwValue) return;
		pwSaving = true;
		try {
			await api.put(`/api/v1/domains/${enc(domainName)}/halo/users/${enc(pwTarget)}/password`, {
				password: pwValue
			});
			toastStore.success(`Updated password for ${pwTarget}.`);
			pwTarget = '';
			pwValue = '';
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update password.');
		} finally {
			pwSaving = false;
		}
	}
</script>

<div class="space-y-5">
	<!-- Mode Selector & Enable Card -->
	<div class="card">
		<div class="card-header flex flex-wrap items-center justify-between gap-2">
			<div class="flex items-center gap-2">
				<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
					<KeyRound class="h-4 w-4" style="color: var(--accent-text);" />
					<span>Identity &amp; Access (Halo)</span>
				</h2>
				<Badge variant={enabled ? 'success' : 'neutral'}>{enabled ? 'Enabled' : 'Disabled'}</Badge>
			</div>
			<button
				type="button"
				class="btn btn-sm btn-primary"
				disabled={saving || !dirty}
				onclick={saveConfig}
			>
				<Save class="h-3.5 w-3.5" />
				<span>{saving ? 'Saving…' : 'Save Halo'}</span>
			</button>
		</div>

		<div class="card-body space-y-4">
			<!-- 2-Card Segmented Mode Selector -->
			<div class="grid grid-cols-1 gap-3 sm:grid-cols-2" role="radiogroup" aria-label="Halo identity mode">
				<button
					type="button"
					role="radio"
					aria-checked={bindingMode === 'realm'}
					class="rounded-xl border p-4 text-left transition-colors"
					style={bindingMode === 'realm'
						? 'background: var(--accent-muted); border-color: var(--accent-text);'
						: 'background: var(--bg-surface); border-color: var(--border);'}
					onclick={() => (bindingMode = 'realm')}
				>
					<div class="flex items-center justify-between gap-2">
						<span class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
							<ShieldCheck class="h-4 w-4" style="color: var(--accent-text);" />
							Connected Realm
						</span>
						<Badge variant="primary">Recommended</Badge>
					</div>
					<p class="mt-1 text-xs" style="color: var(--text-muted);">
						Attach a shared realm with passkeys, MFA, SSO cookies, signed X-Halo-JWT headers, and path rules.
					</p>
				</button>

				<button
					type="button"
					role="radio"
					aria-checked={bindingMode === 'legacy'}
					class="rounded-xl border p-4 text-left transition-colors"
					style={bindingMode === 'legacy'
						? 'background: var(--accent-muted); border-color: var(--accent-text);'
						: 'background: var(--bg-surface); border-color: var(--border);'}
					onclick={() => (bindingMode = 'legacy')}
				>
					<div class="flex items-center justify-between gap-2">
						<span class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
							<Users class="h-4 w-4" style="color: var(--text-secondary);" />
							Legacy Local Users
						</span>
						{#if users.length > 0}
							<Badge variant="neutral">{users.length} user{users.length === 1 ? '' : 's'}</Badge>
						{/if}
					</div>
					<p class="mt-1 text-xs" style="color: var(--text-muted);">
						Simple per-site username &amp; password gate for staging sites without a shared realm.
					</p>
				</button>
			</div>

			<div
				class="rounded-xl border p-4"
				style="background: var(--bg-raised); border-color: var(--border);"
			>
				<ToggleSwitch
					bind:checked={enabled}
					tone="success"
					label={bindingMode === 'realm'
						? `Enable Halo identity on ${domainName}`
						: `Require Halo login to access ${domainName}`}
					description={bindingMode === 'realm'
						? 'Serves /.edge/login, /.edge/account, and /.well-known/jwks.json at the edge and injects verified identity headers.'
						: 'Visitors must sign in with an authorized account below before any request reaches your backend.'}
				/>
			</div>
		</div>
	</div>

	{#if bindingMode === 'realm'}
		<!-- Connected Realm Configuration -->
		<div class="card">
			<div class="card-header flex flex-wrap items-center justify-between gap-2">
				<div>
					<h3 class="text-sm font-semibold" style="color: var(--text-primary);">
						Realm &amp; Access Mode
					</h3>
					<p class="text-xs" style="color: var(--text-muted);">
						Choose which identity realm governs {domainName} and whether anonymous visitors are gated or passed through.
					</p>
				</div>
				{#if authStore.isAdmin}
					<a href="/halo" class="btn btn-sm btn-secondary shrink-0">
						<span>Manage Realms</span>
						<ExternalLink class="h-3.5 w-3.5" />
					</a>
				{/if}
			</div>

			<div class="card-body space-y-4">
				<div>
					<label class="label" for="halo-realm-picker">Connected Realm</label>
					<FilterableSelect
						id="halo-realm-picker"
						placeholder="Select an identity realm…"
						options={realmOptions}
						value={realmId}
						onchange={(v) => (realmId = v)}
					/>
					{#if realms.length === 0 && authStore.isAdmin}
						<p class="field-hint">
							No realms exist yet. <a href="/halo" class="underline" style="color: var(--accent-text);">Create one under Identity &amp; Access</a>.
						</p>
					{/if}
				</div>

				<!-- Gate vs Passthrough 2-card selector -->
				<div class="space-y-1.5">
					<span class="label">Access Mode</span>
					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2" role="radiogroup" aria-label="Realm access mode">
						<button
							type="button"
							role="radio"
							aria-checked={accessMode === 'gate'}
							class="rounded-xl border p-3.5 text-left transition-colors"
							style={accessMode === 'gate'
								? 'background: var(--accent-muted); border-color: var(--accent-text);'
								: 'background: var(--bg-surface); border-color: var(--border);'}
							onclick={() => (accessMode = 'gate')}
						>
							<div class="text-sm font-semibold" style="color: var(--text-primary);">
								Gate (Require Login)
							</div>
							<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
								Redirects anonymous visitors to <code class="font-mono">/.edge/login</code> unless a path is excluded.
							</p>
						</button>

						<button
							type="button"
							role="radio"
							aria-checked={accessMode === 'passthrough'}
							class="rounded-xl border p-3.5 text-left transition-colors"
							style={accessMode === 'passthrough'
								? 'background: var(--accent-muted); border-color: var(--accent-text);'
								: 'background: var(--bg-surface); border-color: var(--border);'}
							onclick={() => (accessMode = 'passthrough')}
						>
							<div class="text-sm font-semibold" style="color: var(--text-primary);">
								Passthrough (Optional Identity)
							</div>
							<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
								Allows anonymous browsing, injects signed <code class="font-mono">X-Halo-*</code> headers for logged-in users, and enforces path rules below.
							</p>
						</button>
					</div>
				</div>

				<!-- Expose Root Route Aliases -->
				<div class="space-y-3 rounded-xl border p-3.5" style="border-color: var(--border);">
					<ToggleSwitch
						id="halo-root-routes"
						label="Expose Root Route Aliases"
						description="Optionally mount friendly paths like /login and /account in addition to canonical flat /.edge/* endpoints."
						bind:checked={exposeRootRoutes}
					/>
					{#if exposeRootRoutes}
						<div class="space-y-2 border-t pt-3" style="border-color: var(--border);">
							<div class="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
								<div>
									<label class="label text-xs" for="halo-p-login">Login Path</label>
									<input id="halo-p-login" class="input font-mono text-xs" placeholder="/login" bind:value={loginPath} />
								</div>
								<div>
									<label class="label text-xs" for="halo-p-logout">Logout Path</label>
									<input id="halo-p-logout" class="input font-mono text-xs" placeholder="/logout" bind:value={logoutPath} />
								</div>
								<div>
									<label class="label text-xs" for="halo-p-register">Register Path</label>
									<input id="halo-p-register" class="input font-mono text-xs" placeholder="/register" bind:value={registerPath} />
								</div>
								<div>
									<label class="label text-xs" for="halo-p-account">Account Path</label>
									<input id="halo-p-account" class="input font-mono text-xs" placeholder="/account" bind:value={accountPath} />
								</div>
							</div>
							<p class="field-hint">
								Canonical endpoints always serve under <code class="font-mono">/.edge/login</code>, <code class="font-mono">/.edge/logout</code>, <code class="font-mono">/.edge/register</code>, and <code class="font-mono">/.edge/account</code>.
							</p>
						</div>
					{/if}
				</div>
			</div>
		</div>

		<!-- Ordered Protected Path Rules -->
		<div class="card">
			<div class="card-header flex flex-wrap items-center justify-between gap-2">
				<div>
					<h3 class="text-sm font-semibold" style="color: var(--text-primary);">
						Protected Path Rules ({protectedRules.length})
					</h3>
					<p class="text-xs" style="color: var(--text-muted);">
						Evaluated top-to-bottom. Require sign-in, specific roles, or MFA on sensitive routes.
					</p>
				</div>
				<button type="button" class="btn btn-sm btn-secondary" onclick={addPathRule}>
					<Plus class="h-3.5 w-3.5" />
					Add Rule
				</button>
			</div>

			<div class="card-body">
				{#if protectedRules.length === 0}
					<p class="text-xs" style="color: var(--text-muted);">
						No path-specific RBAC rules configured yet.
					</p>
				{:else}
					<div class="space-y-3">
						{#each protectedRules as rule, idx (rule._id)}
							<div
								class="grid grid-cols-1 items-end gap-3 rounded-xl border p-3.5 lg:grid-cols-[1.2fr_1.2fr_1.2fr_auto_auto]"
								style="background: var(--bg-surface); border-color: var(--border);"
							>
								<div>
									<label class="label text-xs" for="halo-r-path-{rule._id}">Path Prefix</label>
									<input
										id="halo-r-path-{rule._id}"
										class="input font-mono text-xs"
										placeholder="/admin"
										bind:value={rule.path_prefix}
									/>
								</div>
								<div>
									<label class="label text-xs" for="halo-r-meth-{rule._id}">Methods</label>
									<FilterableMultiSelect
										id="halo-r-meth-{rule._id}"
										mono
										placeholder="All methods"
										emptyLabel="All"
										options={HTTP_METHOD_OPTIONS}
										bind:selected={rule.methods}
									/>
								</div>
								<div>
									<label class="label text-xs" for="halo-r-roles-{rule._id}">Required Roles</label>
									<input
										id="halo-r-roles-{rule._id}"
										class="input font-mono text-xs"
										placeholder="admin, editor (any if blank)"
										bind:value={rule.requiredRolesText}
									/>
								</div>
								<div class="pb-1">
									<ToggleSwitch compact label="Require MFA" bind:checked={rule.require_mfa} />
								</div>
								<div class="flex items-center justify-end gap-1 pb-0.5">
									<button
										type="button"
										class="btn btn-xs btn-ghost"
										disabled={idx === 0}
										aria-label="Move rule up"
										onclick={() => movePathRule(idx, -1)}
									>
										<ArrowUp class="h-3.5 w-3.5" />
									</button>
									<button
										type="button"
										class="btn btn-xs btn-ghost"
										disabled={idx === protectedRules.length - 1}
										aria-label="Move rule down"
										onclick={() => movePathRule(idx, 1)}
									>
										<ArrowDown class="h-3.5 w-3.5" />
									</button>
									<button
										type="button"
										class="btn btn-xs btn-danger-ghost"
										aria-label="Remove path rule"
										onclick={() => removePathRule(rule._id)}
									>
										<Trash2 class="h-3.5 w-3.5" />
									</button>
								</div>
							</div>
						{/each}
					</div>
				{/if}
			</div>
		</div>

		<!-- Collapsed: Session, Exclusions & Tor -->
		<CollapsibleSection
			title="Session, Exclusions & Tor"
			subtitle="Bypass paths for Gate mode and Tor .onion session cookie compatibility."
			summary={sessionSummary}
			bind:open={advancedOpen}
		>
			<div class="space-y-4">
				{#if accessMode === 'gate'}
					<div>
						<label class="label" for="halo-realm-excludes">
							Public Excluded Path Prefixes (one per line)
						</label>
						<textarea
							id="halo-realm-excludes"
							rows="3"
							class="textarea font-mono text-xs"
							placeholder="/healthz&#10;/.well-known/"
							bind:value={excludePrefixesText}
						></textarea>
					</div>
				{/if}
				<ToggleSwitch
					id="halo-allow-onion-http"
					label="Allow .onion HTTP Session Cookies"
					description="Permits session cookies over Tor .onion HTTP connections when a .onion mirror is attached to this site."
					bind:checked={allowOnionHttp}
				/>
			</div>
		</CollapsibleSection>
	{:else}
		<!-- Legacy Local Users (100% Backwards-Compatible) -->
		<div class="card">
			<div class="card-header">
				<div>
					<h3 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
						<Lock class="h-4 w-4" style="color: var(--accent-text);" />
						<span>Authorized Site Users ({users.length})</span>
					</h3>
					<p class="text-xs" style="color: var(--text-muted);">
						Password-protect this site at the edge with inline credentials. Add at least one user before turning the gate on.
					</p>
				</div>
			</div>
			<div class="card-body space-y-4">
				<form class="grid grid-cols-1 items-end gap-3 sm:grid-cols-3" onsubmit={addUser}>
					<div>
						<label class="label" for="halo-new-user">Username</label>
						<input
							id="halo-new-user"
							type="text"
							class="input"
							placeholder="alice"
							bind:value={newUsername}
							required
						/>
					</div>
					<div>
						<label class="label" for="halo-new-pass">Password</label>
						<input
							id="halo-new-pass"
							type="password"
							class="input"
							placeholder="Strong password…"
							bind:value={newPassword}
							required
						/>
					</div>
					<div>
						<button type="submit" class="btn btn-primary w-full" disabled={addingUser}>
							<Plus class="h-4 w-4" />
							<span>{addingUser ? 'Adding…' : 'Add User'}</span>
						</button>
					</div>
				</form>

				{#if users.length === 0}
					<EmptyState
						title="No authorized users yet"
						description="Create at least one username & password above before turning on the Site Login Gate."
					/>
				{:else}
					<div class="divide-y rounded-lg border" style="border-color: var(--border);">
						{#each users as u, idx (`${u}-${idx}`)}
							<div class="flex items-center justify-between gap-2 px-4 py-2.5">
								<span class="font-mono text-sm font-medium" style="color: var(--text-primary);">{u}</span>
								<div class="flex items-center gap-1.5">
									<button
										type="button"
										class="btn btn-sm btn-secondary"
										onclick={() => {
											pwTarget = u;
											pwValue = '';
										}}
									>
										<Key class="h-3.5 w-3.5" /> Change Password
									</button>
									<button
										type="button"
										class="btn btn-sm btn-danger-ghost"
										aria-label="Delete user {u}"
										onclick={() => removeUser(u)}
									>
										<Trash2 class="h-3.5 w-3.5" />
									</button>
								</div>
							</div>
						{/each}
					</div>
				{/if}
			</div>
		</div>

		<CollapsibleSection
			title="Session Cookie & Excluded Paths"
			subtitle="Customize session duration, cookie name, and public paths that bypass the login screen."
			summary={sessionSummary}
			disabled={!enabled}
			bind:open={advancedOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="halo-cookie">Session Cookie Name</label>
						<input
							id="halo-cookie"
							type="text"
							class="input font-mono"
							placeholder="__Host-flaron-halo"
							bind:value={cookieName}
						/>
						<p class="field-hint">Must start with <code class="font-mono">__Host-</code> when set.</p>
					</div>
					<div>
						<label class="label" for="halo-ttl">Session Duration (days)</label>
						<input
							id="halo-ttl"
							type="number"
							min="1"
							max="365"
							class="input font-mono"
							bind:value={sessionTTLDays}
						/>
					</div>
				</div>

				<div>
					<label class="label" for="halo-excludes">Public Excluded Path Prefixes (one per line)</label>
					<textarea
						id="halo-excludes"
						rows="3"
						class="textarea font-mono"
						placeholder="/healthz&#10;/.well-known/"
						bind:value={excludePrefixesText}
					></textarea>
				</div>
			</div>
		</CollapsibleSection>
	{/if}

	<DirtyGuard
		{dirty}
		{saving}
		message="Unsaved Halo settings."
		onSave={saveConfig}
		onReset={load}
	/>
</div>

<Modal
	open={pwTarget !== ''}
	title="Update User Password"
	subtitle="Set a new password for {pwTarget}"
	size="sm"
	onClose={() => (pwTarget = '')}
>
	<form id="halo-pw-form" class="space-y-3" onsubmit={updateUserPassword}>
		<div>
			<label class="label" for="halo-pw-new">New Password</label>
			<input id="halo-pw-new" type="password" class="input" bind:value={pwValue} required />
		</div>
	</form>
	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (pwTarget = '')}>Cancel</button>
		<button type="submit" form="halo-pw-form" class="btn btn-primary" disabled={pwSaving}>
			{pwSaving ? 'Updating…' : 'Update Password'}
		</button>
	{/snippet}
</Modal>
