<script lang="ts">
	import { onMount } from 'svelte';
	import { Plus, Trash2, Key, Save, Lock } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DirtyGuard,
		EmptyState,
		Modal,
		ToggleSwitch
	} from '$lib/components';
	import type { HaloConfig } from '$lib/types';

	interface Props {
		domainName: string;
		onDirtyChange?: (dirty: boolean) => void;
		onStatusChange?: (enabled: boolean) => void;
	}

	let { domainName, onDirtyChange, onStatusChange }: Props = $props();

	let loading = $state(true);
	let saving = $state(false);
	let enabled = $state(false);
	let users = $state<string[]>([]);
	let excludePrefixesText = $state('');
	let cookieName = $state('');
	let sessionTTLDays = $state(7);
	let initialSnap = $state('');
	let advancedOpen = $state(false);

	// Add user inline form
	let newUsername = $state('');
	let newPassword = $state('');
	let addingUser = $state(false);

	// Change password modal
	let pwTarget = $state('');
	let pwValue = $state('');
	let pwSaving = $state(false);

	function snap(): string {
		return JSON.stringify({
			enabled,
			exclude: splitLinesOrCommas(excludePrefixesText),
			cookieName: cookieName.trim(),
			sessionTTLDays: Number(sessionTTLDays) || 7
		});
	}

	function apply(cfg: HaloConfig | null) {
		enabled = Boolean(cfg?.enabled);
		users = cfg?.users ?? [];
		excludePrefixesText = joinLines(cfg?.exclude_path_prefixes);
		cookieName = cfg?.cookie_name ?? '';
		sessionTTLDays = cfg?.session_ttl_days ?? 7;
		initialSnap = snap();
		onStatusChange?.(enabled);
	}

	async function load() {
		loading = true;
		try {
			const data = await api.get<HaloConfig>(`/api/v1/domains/${enc(domainName)}/halo`);
			apply(data);
		} catch (err) {
			if (err instanceof ApiError && err.status === 404) {
				apply(null);
			} else {
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to load Login Gate config.');
			}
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
		return `Session ${sessionTTLDays}d · ${ex} excluded path${ex === 1 ? '' : 's'}${cookieName.trim() ? ` · ${cookieName.trim()}` : ''}`;
	});

	async function saveConfig() {
		if (enabled && users.length === 0) {
			toastStore.error('Add at least one authorized user above before enabling the login gate.');
			return;
		}
		saving = true;
		try {
			const updated = await api.put<HaloConfig>(`/api/v1/domains/${enc(domainName)}/halo`, {
				enabled,
				exclude_path_prefixes: splitLinesOrCommas(excludePrefixesText),
				cookie_name: cookieName.trim(),
				session_ttl_days: Number(sessionTTLDays) || 7
			});
			apply(updated);
			toastStore.success('Site Login Gate (Halo) settings saved.');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save Login Gate settings.');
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
	<!-- Authorized Users First -->
	<div class="card">
		<div class="card-header">
			<div>
				<h2 class="flex items-center gap-2 text-sm font-semibold" style="color: var(--text-primary);">
					<Lock class="h-4 w-4" style="color: var(--accent-text);" />
					<span>Authorized Site Users ({users.length})</span>
				</h2>
				<p class="text-xs" style="color: var(--text-muted);">
					Password-protect this entire site or staging environment at the edge. Add at least one user before turning the gate on.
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

	<!-- Login Gate Toggle -->
	<div class="card">
		<div class="card-header">
			<div class="flex items-center gap-2">
				<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
					Site Login Gate (Halo)
				</h2>
				<Badge variant={enabled ? 'success' : 'neutral'}>{enabled ? 'Enabled' : 'Disabled'}</Badge>
			</div>
			<button type="button" class="btn btn-sm btn-primary" disabled={saving || !dirty} onclick={saveConfig}>
				<Save class="h-3.5 w-3.5" />
				<span>{saving ? 'Saving…' : 'Save Login Gate'}</span>
			</button>
		</div>

		<div class="card-body">
			<div
				class="rounded-xl border p-4"
				style="background: var(--bg-raised); border-color: var(--border);"
			>
				<ToggleSwitch
					bind:checked={enabled}
					tone="success"
					label="Require Halo login to access {domainName}"
					description="Visitors must sign in with an authorized account above before any request reaches your backend."
				/>
			</div>
		</div>
	</div>

	<!-- Collapsible Session & Excluded Paths -->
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

	<DirtyGuard
		{dirty}
		{saving}
		message="Unsaved Login Gate settings."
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
