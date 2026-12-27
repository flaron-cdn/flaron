<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertTriangle,
		Check,
		CheckCircle2,
		Copy,
		KeyRound,
		Link2,
		Lock,
		LogOut,
		Pencil,
		RefreshCw,
		ShieldOff,
		Trash2,
		UserPlus
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatDateTime, formatRelativeTime } from '$lib/format';
	import {
		Badge,
		DataTable,
		EmptyState,
		FilterableMultiSelect,
		FilterableSelect,
		Modal,
		SlideOver,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, SelectOption } from '$lib/components';
	import {
		unwrapList,
		type HaloInviteCreateRequest,
		type HaloInviteCreateResponse,
		type HaloInviteDTO,
		type HaloRealmDTO,
		type HaloRealmRole,
		type HaloResetLinkResponse,
		type HaloUserRecordDTO
	} from '../haloTypes';

	interface Props {
		realms: HaloRealmDTO[];
		selectedRealmId: string;
		boundDomains?: string[];
		createSignal: number;
		onSelectRealm: (id: string) => void;
		onRefresh?: () => Promise<void>;
	}

	let {
		realms,
		selectedRealmId,
		boundDomains = [],
		createSignal,
		onSelectRealm,
		onRefresh
	}: Props = $props();

	type UserRow = HaloUserRecordDTO & Record<string, unknown>;
	type InviteRow = HaloInviteDTO & Record<string, unknown>;

	const REALM_ROLE_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Member (Standard)', description: 'Standard user with no delegated admin access' },
		{ value: 'admin', label: 'Admin — Manage members & invites', description: 'Access /.edge/admin for members and invites' },
		{ value: 'owner', label: 'Owner — Full delegated realm control', description: 'Can also promote/demote Admins & manage Owners' }
	];

	let realm = $derived(realms.find((r) => r.id === selectedRealmId) ?? null);
	let hasEmailProvider = $derived(Boolean(realm?.email_provider_id));
	let defaultBaseUrl = $derived(boundDomains[0] ? `https://${boundDomains[0]}` : '');

	let realmOptions = $derived<SelectOption[]>(
		realms.map((r) => ({ value: r.id, label: r.display_name, description: r.id }))
	);

	let roleOptions = $derived<SelectOption[]>(
		(realm?.role_definitions ?? []).map((r) => ({
			value: r.name,
			label: r.label ? `${r.label} (${r.name})` : r.name,
			description: r.description || undefined
		}))
	);

	let groupOptions = $derived<SelectOption[]>(
		(realm?.group_definitions ?? []).map((g) => ({
			value: g.name,
			label: g.label ? `${g.label} (@${g.name})` : `@${g.name}`,
			description: g.description || undefined
		}))
	);

	let viewMode = $state<'users' | 'invites'>('users');
	let loading = $state(false);
	let users = $state<HaloUserRecordDTO[]>([]);
	let invites = $state<HaloInviteDTO[]>([]);
	let busyId = $state<string | null>(null);
	let copiedLink = $state(false);
	let copyTimer: ReturnType<typeof setTimeout> | null = null;

	// Add / Invite SlideOver
	let addOpen = $state(false);
	let addMode = $state<'invite' | 'direct'>('invite');
	let addUsername = $state('');
	let addLockUsername = $state(false);
	let addEmail = $state('');
	let addSendEmail = $state(false);
	let addDisplayName = $state('');
	let addPassword = $state('');
	let addRealmRole = $state<HaloRealmRole>('');
	let addRoles = $state<string[]>([]);
	let addGroups = $state<string[]>([]);
	let addExpireHours = $state(72);
	let addSaving = $state(false);
	let addError = $state('');

	// Edit User SlideOver
	let editUser = $state<HaloUserRecordDTO | null>(null);
	let editDisplayName = $state('');
	let editEmail = $state('');
	let editEmailVerified = $state(false);
	let editRealmRole = $state<HaloRealmRole>('');
	let editRoles = $state<string[]>([]);
	let editGroups = $state<string[]>([]);
	let editDisabled = $state(false);
	let editPasswordDisabled = $state(false);
	let editNewPassword = $state('');
	let editSaving = $state(false);
	let editError = $state('');

	// Mint Reset Link Modal
	let resetTarget = $state<HaloUserRecordDTO | null>(null);
	let resetTtlMinutes = $state(30);
	let resetClearMfa = $state(false);
	let resetSaving = $state(false);
	let resetError = $state('');

	// Shared One-Time Link Reveal State (cleared on close, realm switch, and onDestroy)
	let linkModalOpen = $state(false);
	let linkModalTitle = $state('');
	let linkModalSubtitle = $state('');
	let linkModalUrl = $state<string | null>(null);
	let linkModalExpiry = $state<number | null>(null);
	let linkModalNote = $state('');
	let linkModalWarn = $state('');

	let userRows = $derived(users as UserRow[]);
	let inviteRows = $derived(invites as InviteRow[]);

	let lastCreateSignal = 0;
	$effect(() => {
		if (createSignal > lastCreateSignal) {
			lastCreateSignal = createSignal;
			if (selectedRealmId) openAddSlideOver();
		}
	});

	function tierRank(role?: string): number {
		if (role === 'owner') return 2;
		if (role === 'admin') return 1;
		return 0;
	}

	function effectiveTierOf(u: HaloUserRecordDTO): { tier: HaloRealmRole; viaRole: boolean } {
		const directRank = tierRank(u.realm_role);
		const allRoles = new Set([...(u.roles ?? []), ...(u.effective_roles ?? [])]);
		let roleRank = 0;
		for (const r of realm?.realm_owner_roles ?? []) {
			if (allRoles.has(r)) roleRank = Math.max(roleRank, 2);
		}
		for (const r of realm?.realm_admin_roles ?? []) {
			if (allRoles.has(r)) roleRank = Math.max(roleRank, 1);
		}
		if (roleRank > directRank) {
			return { tier: roleRank === 2 ? 'owner' : 'admin', viaRole: true };
		}
		return { tier: (u.realm_role as HaloRealmRole) || '', viaRole: false };
	}

	function inheritedDelta(direct?: string[], effective?: string[]): string[] {
		const directSet = new Set(direct ?? []);
		return (effective ?? []).filter((x) => !directSet.has(x));
	}

	function clearLinkModal() {
		linkModalOpen = false;
		linkModalTitle = '';
		linkModalSubtitle = '';
		linkModalUrl = null;
		linkModalExpiry = null;
		linkModalNote = '';
		linkModalWarn = '';
		copiedLink = false;
	}

	function closeResetModal() {
		resetTarget = null;
		resetTtlMinutes = 30;
		resetClearMfa = false;
		resetError = '';
	}

	onDestroy(() => {
		clearLinkModal();
		closeResetModal();
		if (copyTimer) clearTimeout(copyTimer);
	});

	let loadSeq = 0;
	async function loadRealmData(realmId: string) {
		if (!realmId) {
			users = [];
			invites = [];
			return;
		}
		const seq = ++loadSeq;
		loading = true;
		try {
			const [uRes, iRes] = await Promise.all([
				api.get<unknown>(`/api/v1/halo/realms/${enc(realmId)}/users`).catch(() => []),
				api.get<unknown>(`/api/v1/halo/realms/${enc(realmId)}/invites`).catch(() => [])
			]);
			if (seq !== loadSeq) return;
			users = unwrapList<HaloUserRecordDTO>(uRes, 'users');
			invites = unwrapList<HaloInviteDTO>(iRes, 'invites');
		} catch (err) {
			if (seq !== loadSeq) return;
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load realm users');
		} finally {
			if (seq === loadSeq) loading = false;
		}
	}

	let prevRealmId = '';
	$effect(() => {
		const rid = selectedRealmId;
		if (rid !== prevRealmId) {
			prevRealmId = rid;
			clearLinkModal();
			closeResetModal();
			loadRealmData(rid);
		}
	});

	const userColumns: ColumnDef<UserRow>[] = [
		{
			key: 'username',
			label: 'User',
			sortable: true,
			sortValue: (r) => `${r.username || ''} ${r.email || ''}`.toLowerCase()
		},
		{ key: 'roles', label: 'Roles & Groups', hideOnMobile: true },
		{ key: 'factors', label: 'Auth Factors', hideOnMobile: true },
		{
			key: 'status',
			label: 'Status',
			sortable: true,
			sortValue: (r) => (r.disabled ? 0 : 1)
		},
		{
			key: 'last_login_at_unix',
			label: 'Last Login',
			sortable: true,
			hideOnMobile: true,
			sortValue: (r) => r.last_login_at_unix ?? 0
		},
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const inviteColumns: ColumnDef<InviteRow>[] = [
		{
			key: 'recipient',
			label: 'Recipient',
			sortable: true,
			sortValue: (r) => `${r.username ?? ''} ${r.email ?? ''} ${r.token_hash}`.toLowerCase()
		},
		{ key: 'roles', label: 'Tier & Roles', hideOnMobile: true },
		{ key: 'created_by', label: 'Created By', hideOnMobile: true },
		{
			key: 'expires_at_unix',
			label: 'Expires',
			sortable: true,
			sortValue: (r) => r.expires_at_unix ?? 0
		},
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	function openAddSlideOver() {
		addMode = 'invite';
		addUsername = '';
		addLockUsername = false;
		addEmail = '';
		addSendEmail = hasEmailProvider;
		addDisplayName = '';
		addPassword = '';
		addRealmRole = '';
		addRoles = [];
		addGroups = [];
		addExpireHours = 72;
		addError = '';
		addOpen = true;
	}

	function closeAddSlideOver() {
		addOpen = false;
		addPassword = '';
		addError = '';
	}

	function openEditUser(u: HaloUserRecordDTO) {
		editUser = u;
		editDisplayName = u.display_name || '';
		editEmail = u.email || '';
		editEmailVerified = Boolean(u.email_verified);
		editRealmRole = (u.realm_role as HaloRealmRole) || '';
		editRoles = [...(u.roles ?? [])];
		editGroups = [...(u.groups ?? [])];
		editDisabled = Boolean(u.disabled);
		editPasswordDisabled = Boolean(u.password_disabled);
		editNewPassword = '';
		editError = '';
	}

	function closeEditUser() {
		editUser = null;
		editNewPassword = '';
		editError = '';
	}

	function openResetModal(u: HaloUserRecordDTO) {
		resetTarget = u;
		resetTtlMinutes = 30;
		resetClearMfa = false;
		resetError = '';
	}

	async function copyLink() {
		if (!linkModalUrl) return;
		try {
			await navigator.clipboard.writeText(linkModalUrl);
			copiedLink = true;
			if (copyTimer) clearTimeout(copyTimer);
			copyTimer = setTimeout(() => (copiedLink = false), 1500);
			toastStore.success('Copied link to clipboard.');
		} catch {
			toastStore.error('Failed to copy link.');
		}
	}

	async function handleAddUser(e: SubmitEvent) {
		e.preventDefault();
		if (!selectedRealmId) return;
		addError = '';

		if (addMode === 'direct') {
			if (!addUsername.trim()) {
				addError = 'Username is required.';
				return;
			}
			if (addPassword && addPassword.length < 12) {
				addError = 'Password must be at least 12 characters.';
				return;
			}
		}

		addSaving = true;
		try {
			if (addMode === 'invite') {
				const cleanEmail = addEmail.trim();
				const cleanUser = addUsername.trim();
				const payload: HaloInviteCreateRequest = {
					username: cleanUser || undefined,
					lock_username: Boolean(cleanUser && addLockUsername),
					display_name: addDisplayName.trim() || undefined,
					email: cleanEmail || undefined,
					roles: [...addRoles],
					groups: [...addGroups],
					realm_role: addRealmRole || undefined,
					ttl_hours: Math.min(168, Math.max(1, Number(addExpireHours) || 72)),
					base_url: defaultBaseUrl || undefined,
					send_email: Boolean(cleanEmail && hasEmailProvider && addSendEmail)
				};
				const res = await api.post<HaloInviteCreateResponse>(
					`/api/v1/halo/realms/${enc(selectedRealmId)}/invites`,
					payload
				);
				closeAddSlideOver();
				toastStore.success('Invite link created.');
				await Promise.all([loadRealmData(selectedRealmId), onRefresh?.()]);
				if (res?.invite_url) {
					linkModalTitle = 'One-Time Invite Link';
					linkModalSubtitle = cleanEmail
						? `Invite for ${cleanEmail}`
						: cleanUser
							? `Invite for ${cleanUser}`
							: `Realm "${realm?.display_name || selectedRealmId}"`;
					linkModalUrl = res.invite_url;
					linkModalExpiry = res.expires_at_unix ?? null;
					linkModalNote = res.email_sent && cleanEmail ? `Also emailed to ${cleanEmail}.` : '';
					linkModalWarn =
						!res.email_sent && res.email_error ? `Email delivery failed: ${res.email_error}` : '';
					copiedLink = false;
					linkModalOpen = true;
				}
			} else {
				await api.post(`/api/v1/halo/realms/${enc(selectedRealmId)}/users`, {
					invite: false,
					username: addUsername.trim(),
					email: addEmail.trim(),
					display_name: addDisplayName.trim(),
					password: addPassword || undefined,
					realm_role: addRealmRole || undefined,
					roles: [...addRoles],
					groups: [...addGroups]
				});
				toastStore.success(`Created user "${addUsername.trim()}".`);
				closeAddSlideOver();
				await Promise.all([loadRealmData(selectedRealmId), onRefresh?.()]);
			}
		} catch (err) {
			addError = err instanceof ApiError ? err.message : 'Failed to create or invite user';
		} finally {
			addSaving = false;
		}
	}

	async function handleEditUser(e: SubmitEvent) {
		e.preventDefault();
		if (!editUser || !selectedRealmId) return;
		editError = '';
		if (editNewPassword && editNewPassword.length < 12) {
			editError = 'Replacement password must be at least 12 characters.';
			return;
		}

		editSaving = true;
		try {
			const payload: Record<string, unknown> = {
				display_name: editDisplayName.trim(),
				email: editEmail.trim(),
				email_verified: editEmailVerified,
				realm_role: editRealmRole,
				roles: [...editRoles],
				groups: [...editGroups],
				disabled: editDisabled,
				password_disabled: editPasswordDisabled
			};
			if (editNewPassword) {
				payload.password = editNewPassword;
			}
			await api.put(
				`/api/v1/halo/realms/${enc(selectedRealmId)}/users/${enc(editUser.id)}`,
				payload
			);
			toastStore.success(`Updated user "${editUser.username}".`);
			closeEditUser();
			await Promise.all([loadRealmData(selectedRealmId), onRefresh?.()]);
		} catch (err) {
			editError = err instanceof ApiError ? err.message : 'Failed to update user';
		} finally {
			editSaving = false;
		}
	}

	async function handleMintResetLink(e: SubmitEvent) {
		e.preventDefault();
		if (!resetTarget || !selectedRealmId) return;
		resetError = '';
		const target = resetTarget;
		const ttl = Math.min(1440, Math.max(5, Number(resetTtlMinutes) || 30));

		resetSaving = true;
		try {
			const res = await api.post<HaloResetLinkResponse>(
				`/api/v1/halo/realms/${enc(selectedRealmId)}/users/${enc(target.id)}/reset-link`,
				{
					ttl_minutes: ttl,
					clear_mfa: resetClearMfa,
					base_url: defaultBaseUrl || undefined
				}
			);
			closeResetModal();
			toastStore.success(`Created password reset link for "${target.username}".`);
			await loadRealmData(selectedRealmId);
			if (res?.reset_url) {
				linkModalTitle = 'One-Time Password Reset Link';
				linkModalSubtitle = `Reset link for "${target.username}".`;
				linkModalUrl = res.reset_url;
				linkModalExpiry = res.expires_at_unix ?? null;
				linkModalNote = res.mfa_cleared
					? 'MFA & passkeys were cleared for this account.'
					: '';
				linkModalWarn = '';
				copiedLink = false;
				linkModalOpen = true;
			}
		} catch (err) {
			resetError = err instanceof ApiError ? err.message : 'Failed to mint reset link';
		} finally {
			resetSaving = false;
		}
	}

	async function handleRevokeSessions(u: HaloUserRecordDTO) {
		const ok = await confirmStore.ask({
			title: `Revoke all sessions for "${u.username}"?`,
			message: 'Immediately signs this user out across every device and bound site.',
			confirmLabel: 'Revoke Sessions',
			danger: true
		});
		if (!ok) return;

		busyId = u.id;
		try {
			await api.post(`/api/v1/halo/realms/${enc(selectedRealmId)}/users/${enc(u.id)}/revoke`);
			toastStore.success(`Revoked active sessions for "${u.username}".`);
			await loadRealmData(selectedRealmId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke sessions');
		} finally {
			busyId = null;
		}
	}

	async function handleResetMfa(u: HaloUserRecordDTO) {
		const ok = await confirmStore.ask({
			title: `Reset MFA for "${u.username}"?`,
			message: 'Clears TOTP secret, recovery codes, and registered passkeys so the user can re-enroll.',
			confirmLabel: 'Reset MFA',
			danger: true
		});
		if (!ok) return;

		busyId = u.id;
		try {
			await api.post(`/api/v1/halo/realms/${enc(selectedRealmId)}/users/${enc(u.id)}/reset-mfa`);
			toastStore.success(`Reset MFA factors for "${u.username}".`);
			await loadRealmData(selectedRealmId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to reset MFA');
		} finally {
			busyId = null;
		}
	}

	async function handleDeleteUser(u: HaloUserRecordDTO) {
		const ok = await confirmStore.ask({
			title: `Delete user "${u.username}"?`,
			message: 'Permanently removes this user account, credentials, and sessions from the realm.',
			confirmLabel: 'Delete User',
			danger: true
		});
		if (!ok) return;

		busyId = u.id;
		try {
			await api.del(`/api/v1/halo/realms/${enc(selectedRealmId)}/users/${enc(u.id)}`);
			toastStore.success(`Deleted user "${u.username}".`);
			await loadRealmData(selectedRealmId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete user');
		} finally {
			busyId = null;
		}
	}

	async function handleRevokeInvite(inv: HaloInviteDTO) {
		const label = inv.username || inv.email || inv.token_hash.slice(0, 12);
		const ok = await confirmStore.ask({
			title: 'Revoke Pending Invite?',
			message: `Invalidate the invite for ${label}?`,
			confirmLabel: 'Revoke Invite',
			danger: true
		});
		if (!ok) return;

		busyId = inv.token_hash;
		try {
			await api.del(
				`/api/v1/halo/realms/${enc(selectedRealmId)}/invites/${enc(inv.token_hash)}`
			);
			toastStore.success('Revoked pending invite.');
			await loadRealmData(selectedRealmId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke invite');
		} finally {
			busyId = null;
		}
	}
</script>

{#if realms.length === 0}
	<div class="card rounded-[5px]! p-6">
		<EmptyState
			title="Create a realm first"
			description="Users and invites belong to an identity realm. Create your first realm on the Realms tab."
		/>
	</div>
{:else}
	<div class="space-y-4">
		<!-- Toolbar: Realm Picker + Users/Invites Switch -->
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div class="flex flex-wrap items-center gap-3">
				<div class="w-64 max-w-full">
					<FilterableSelect
						size="sm"
						ariaLabel="Select realm"
						value={selectedRealmId}
						options={realmOptions}
						onchange={(v) => onSelectRealm(v)}
					/>
				</div>
				<div
					class="inline-grid grid-cols-2 gap-1 rounded-[5px] border p-1"
					style="background: var(--bg-surface); border-color: var(--border);"
					role="group"
					aria-label="Users or pending invites"
				>
					<button
						type="button"
						class="rounded-[3px] px-3 py-1 text-xs font-medium"
						style={viewMode === 'users'
							? 'background: var(--accent); color: var(--on-accent);'
							: 'color: var(--text-secondary);'}
						aria-pressed={viewMode === 'users'}
						onclick={() => (viewMode = 'users')}
					>
						Users ({users.length})
					</button>
					<button
						type="button"
						class="rounded-[3px] px-3 py-1 text-xs font-medium"
						style={viewMode === 'invites'
							? 'background: var(--accent); color: var(--on-accent);'
							: 'color: var(--text-secondary);'}
						aria-pressed={viewMode === 'invites'}
						onclick={() => (viewMode = 'invites')}
					>
						Pending Invites ({invites.length})
					</button>
				</div>
			</div>

			<button
				type="button"
				class="btn btn-sm btn-secondary rounded-[3px]!"
				disabled={loading}
				onclick={() => loadRealmData(selectedRealmId)}
			>
				<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
				Refresh
			</button>
		</div>

		{#if viewMode === 'users'}
			<DataTable
				rows={userRows}
				columns={userColumns}
				rowKey={(r) => r.id}
				searchText={(r) =>
					`${r.username} ${r.email ?? ''} ${r.display_name ?? ''} ${r.realm_role ?? ''} ${(r.roles ?? []).join(' ')} ${(r.effective_roles ?? []).join(' ')} ${(r.groups ?? []).join(' ')}`}
				searchPlaceholder="Search users by name, email, role, or group…"
				defaultSort="username"
				{loading}
				emptyTitle="No users in this realm yet"
				emptyDescription="Create an invite link or add accounts directly."
			>
				{#snippet emptyAction()}
					<button type="button" class="btn btn-primary rounded-[3px]!" onclick={openAddSlideOver}>
						<UserPlus class="h-4 w-4" />
						Invite / Add User
					</button>
				{/snippet}

				{#snippet rowSnippet(row)}
					{@const pkCount = row.passkey_count ?? row.passkeys?.length ?? 0}
					{@const tier = effectiveTierOf(row)}
					{@const inhRoles = inheritedDelta(row.roles, row.effective_roles)}
					{@const inhGroups = inheritedDelta(row.groups, row.effective_groups)}
					{@const inhCount = inhRoles.length + inhGroups.length}
					<td class="px-4 py-3">
						<div class="flex flex-wrap items-center gap-1.5">
							<span class="font-medium" style="color: var(--text-primary);">
								{row.display_name || row.username}
							</span>
							{#if tier.tier === 'owner'}
								<span title={tier.viaRole ? 'Elevated via role' : 'Direct realm owner'}>
									<Badge variant="primary">Owner</Badge>
								</span>
							{:else if tier.tier === 'admin'}
								<span title={tier.viaRole ? 'Elevated via role' : 'Direct realm admin'}>
									<Badge variant="warning">Admin</Badge>
								</span>
							{/if}
						</div>
						<div class="flex flex-wrap items-center gap-1.5 text-xs" style="color: var(--text-muted);">
							<span class="font-mono">{row.username}</span>
							{#if row.email}
								<span>·</span>
								<span>{row.email}</span>
								{#if row.email_verified}
									<span title="Email verified">
										<CheckCircle2 class="h-3.5 w-3.5" style="color: var(--success-text);" />
									</span>
								{/if}
							{/if}
						</div>
					</td>
					<td class="hidden px-4 py-3 md:table-cell">
						<div class="flex flex-wrap gap-1">
							{#each row.roles ?? [] as role (role)}
								<Badge variant="primary" mono>{role}</Badge>
							{/each}
							{#each row.groups ?? [] as grp (grp)}
								<Badge variant="neutral" mono>@{grp}</Badge>
							{/each}
							{#if inhCount > 0}
								<span
									class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[11px]"
									style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
									title={`Inherited: ${[...inhRoles, ...inhGroups.map((g) => '@' + g)].join(', ')}`}
								>
									+{inhCount} inherited
								</span>
							{/if}
							{#if !(row.roles?.length || row.groups?.length || inhCount > 0)}
								<span class="text-xs" style="color: var(--text-muted);">—</span>
							{/if}
						</div>
					</td>
					<td class="hidden px-4 py-3 md:table-cell">
						<div class="flex flex-wrap gap-1">
							{#if row.has_password !== false && !row.password_disabled}
								<Badge variant="neutral">Password</Badge>
							{/if}
							{#if pkCount > 0}
								<Badge variant="success">{pkCount} Passkey{pkCount === 1 ? '' : 's'}</Badge>
							{/if}
							{#if row.totp_enabled}
								<Badge variant="success">TOTP</Badge>
							{/if}
						</div>
					</td>
					<td class="px-4 py-3">
						{#if row.disabled}
							<Badge variant="danger" dot>Disabled</Badge>
						{:else}
							<Badge variant="success" dot>Active</Badge>
						{/if}
					</td>
					<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-muted);">
						{row.last_login_at_unix ? formatRelativeTime(row.last_login_at_unix) : 'Never'}
					</td>
					<td class="px-4 py-3 text-right">
						<div class="inline-flex items-center justify-end gap-1">
							<button
								type="button"
								class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
								title="Edit user"
								aria-label="Edit {row.username}"
								onclick={() => openEditUser(row)}
							>
								<Pencil class="h-3.5 w-3.5" />
							</button>
							<button
								type="button"
								class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
								disabled={busyId === row.id}
								title="Mint password reset link"
								aria-label="Mint reset link for {row.username}"
								onclick={() => openResetModal(row)}
							>
								<KeyRound class="h-3.5 w-3.5" />
							</button>
							<button
								type="button"
								class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
								disabled={busyId === row.id}
								title="Revoke all sessions"
								aria-label="Revoke sessions for {row.username}"
								onclick={() => handleRevokeSessions(row)}
							>
								<LogOut class="h-3.5 w-3.5" />
							</button>
							<button
								type="button"
								class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
								disabled={busyId === row.id}
								title="Reset MFA & Passkeys"
								aria-label="Reset MFA for {row.username}"
								onclick={() => handleResetMfa(row)}
							>
								<ShieldOff class="h-3.5 w-3.5" />
							</button>
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost rounded-[3px]! px-2! py-1! text-xs"
								disabled={busyId === row.id}
								title="Delete user"
								aria-label="Delete {row.username}"
								onclick={() => handleDeleteUser(row)}
							>
								<Trash2 class="h-3.5 w-3.5" />
							</button>
						</div>
					</td>
				{/snippet}
			</DataTable>
		{:else}
			<DataTable
				rows={inviteRows}
				columns={inviteColumns}
				rowKey={(r) => r.token_hash}
				searchText={(r) =>
					`${r.username ?? ''} ${r.display_name ?? ''} ${r.email ?? ''} ${(r.roles ?? []).join(' ')} ${(r.groups ?? []).join(' ')} ${r.created_by ?? ''}`}
				searchPlaceholder="Search pending invites by username, email, or role…"
				{loading}
				emptyTitle="No pending invites"
				emptyDescription="Create a one-time invite link (with or without email) to onboard a new user."
			>
				{#snippet emptyAction()}
					<button type="button" class="btn btn-primary rounded-[3px]!" onclick={openAddSlideOver}>
						<Link2 class="h-4 w-4" />
						Create Invite Link
					</button>
				{/snippet}

				{#snippet rowSnippet(row)}
					{@const primaryLabel = row.username || row.email || `${row.token_hash.slice(0, 12)}…`}
					<td class="px-4 py-3">
						<div class="flex flex-wrap items-center gap-1.5">
							<span class="font-medium" style="color: var(--text-primary);">{primaryLabel}</span>
							{#if row.lock_username}
								<span
									class="inline-flex items-center gap-1 rounded-[3px] border px-1.5 py-0.5 text-[10px]"
									style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
									title="Username locked on registration"
								>
									<Lock class="h-2.5 w-2.5" />
									Locked
								</span>
							{/if}
						</div>
						<div class="flex flex-wrap items-center gap-1.5 text-xs" style="color: var(--text-muted);">
							{#if row.display_name}
								<span>{row.display_name}</span>
							{/if}
							{#if row.username && row.email}
								<span>·</span>
								<span>{row.email}</span>
							{/if}
						</div>
					</td>
					<td class="hidden px-4 py-3 md:table-cell">
						<div class="flex flex-wrap gap-1">
							{#if row.realm_role === 'owner'}
								<Badge variant="primary">Owner</Badge>
							{:else if row.realm_role === 'admin'}
								<Badge variant="warning">Admin</Badge>
							{/if}
							{#each row.roles ?? [] as role (role)}
								<Badge variant="primary" mono>{role}</Badge>
							{/each}
							{#each row.groups ?? [] as grp (grp)}
								<Badge variant="neutral" mono>@{grp}</Badge>
							{/each}
							{#if !row.realm_role && !(row.roles?.length || row.groups?.length)}
								<span class="text-xs" style="color: var(--text-muted);">Standard member</span>
							{/if}
						</div>
					</td>
					<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-muted);">
						{row.created_by || 'CDN Admin'}
					</td>
					<td class="px-4 py-3 text-xs" style="color: var(--text-muted);">
						{row.expires_at_unix ? formatDateTime(row.expires_at_unix) : '—'}
					</td>
					<td class="px-4 py-3 text-right">
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost rounded-[3px]! px-2! py-1! text-xs"
							disabled={busyId === row.token_hash}
							aria-label="Revoke invite for {primaryLabel}"
							onclick={() => handleRevokeInvite(row)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</td>
				{/snippet}
			</DataTable>
		{/if}
	</div>
{/if}

<!-- Add / Invite User SlideOver -->
<SlideOver
	open={addOpen}
	title="Invite or Add User"
	subtitle="Create a one-time invite link or add an account directly in {selectedRealmId}."
	onClose={closeAddSlideOver}
>
	<form id="halo-add-user-form" class="space-y-4" onsubmit={handleAddUser}>
		{#if addError}
			<div
				class="rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{addError}
			</div>
		{/if}

		<div
			class="grid grid-cols-2 gap-1 rounded-[5px] border p-1"
			style="background: var(--bg-surface); border-color: var(--border);"
			role="group"
			aria-label="Onboarding mode"
		>
			<button
				type="button"
				class="flex items-center justify-center gap-1.5 rounded-[3px] px-3 py-2 text-xs font-medium"
				style={addMode === 'invite'
					? 'background: var(--accent); color: var(--on-accent);'
					: 'color: var(--text-secondary);'}
				aria-pressed={addMode === 'invite'}
				onclick={() => (addMode = 'invite')}
			>
				<Link2 class="h-3.5 w-3.5" />
				Create Invite Link
			</button>
			<button
				type="button"
				class="flex items-center justify-center gap-1.5 rounded-[3px] px-3 py-2 text-xs font-medium"
				style={addMode === 'direct'
					? 'background: var(--accent); color: var(--on-accent);'
					: 'color: var(--text-secondary);'}
				aria-pressed={addMode === 'direct'}
				onclick={() => (addMode = 'direct')}
			>
				<UserPlus class="h-3.5 w-3.5" />
				Create Directly
			</button>
		</div>

		{#if addMode === 'invite'}
			<div>
				<label class="label" for="u-inv-user">Username (optional)</label>
				<input
					id="u-inv-user"
					class="input rounded-[3px]! font-mono"
					placeholder="alice"
					bind:value={addUsername}
				/>
			</div>

			{#if addUsername.trim()}
				<div class="rounded-[5px] border p-2.5" style="border-color: var(--border);">
					<ToggleSwitch
						id="u-inv-lock"
						compact
						label="Lock username"
						description="Prevent the invitee from changing this username during registration."
						bind:checked={addLockUsername}
					/>
				</div>
			{/if}

			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="u-inv-name">Display Name (optional)</label>
					<input id="u-inv-name" class="input rounded-[3px]!" placeholder="Alice" bind:value={addDisplayName} />
				</div>
				<div>
					<label class="label" for="u-inv-email">Email (optional)</label>
					<input
						id="u-inv-email"
						type="email"
						class="input rounded-[3px]!"
						placeholder="alice@example.com"
						bind:value={addEmail}
					/>
				</div>
			</div>

			{#if addEmail.trim()}
				<div class="rounded-[5px] border p-2.5" style="border-color: var(--border);">
					<ToggleSwitch
						id="u-inv-send"
						compact
						label="Send invite email"
						description={hasEmailProvider
							? 'Email this link via the realm email provider in addition to showing it once.'
							: 'Attach an Email Provider to this realm to enable email delivery.'}
						disabled={!hasEmailProvider}
						checked={hasEmailProvider ? addSendEmail : false}
						onchange={(v) => {
							if (hasEmailProvider) addSendEmail = v;
						}}
					/>
				</div>
			{/if}

			<div>
				<label class="label" for="u-inv-exp">Expires In (hours)</label>
				<input
					id="u-inv-exp"
					type="number"
					min="1"
					max="168"
					class="input rounded-[3px]! font-mono"
					bind:value={addExpireHours}
				/>
				<p class="field-hint">Range: 1–168 hours (default 72).</p>
			</div>
		{:else}
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="u-dir-user">Username</label>
					<input
						id="u-dir-user"
						class="input rounded-[3px]! font-mono"
						placeholder="alice"
						required
						bind:value={addUsername}
					/>
				</div>
				<div>
					<label class="label" for="u-dir-name">Display Name</label>
					<input id="u-dir-name" class="input rounded-[3px]!" placeholder="Alice" bind:value={addDisplayName} />
				</div>
			</div>
			<div>
				<label class="label" for="u-dir-email">Email (optional)</label>
				<input
					id="u-dir-email"
					type="email"
					class="input rounded-[3px]!"
					placeholder="alice@example.com"
					bind:value={addEmail}
				/>
			</div>
			<div>
				<label class="label" for="u-dir-pw">Initial Password (min 12 chars)</label>
				<input
					id="u-dir-pw"
					type="password"
					autocomplete="new-password"
					class="input rounded-[3px]!"
					placeholder="Leave blank for passkey / magic link only"
					bind:value={addPassword}
				/>
			</div>
		{/if}

		<div>
			<label class="label" for="u-add-tier">Realm Admin Tier</label>
			<FilterableSelect
				id="u-add-tier"
				value={addRealmRole}
				options={REALM_ROLE_OPTIONS}
				onchange={(v) => (addRealmRole = (v === 'admin' || v === 'owner' ? v : ''))}
			/>
		</div>

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="u-add-roles">Roles</label>
				<FilterableMultiSelect
					id="u-add-roles"
					mono
					allowCustom
					placeholder="Select or type role slug…"
					options={roleOptions}
					bind:selected={addRoles}
				/>
			</div>
			<div>
				<label class="label" for="u-add-groups">Groups</label>
				<FilterableMultiSelect
					id="u-add-groups"
					mono
					allowCustom
					placeholder="Select or type group slug…"
					options={groupOptions}
					bind:selected={addGroups}
				/>
			</div>
		</div>
		<p class="field-hint">Pick existing or type a new slug — new slugs auto-register on save.</p>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary rounded-[3px]!" onclick={closeAddSlideOver}>
			Cancel
		</button>
		<button type="submit" form="halo-add-user-form" class="btn btn-primary rounded-[3px]!" disabled={addSaving}>
			{addSaving ? 'Saving…' : addMode === 'invite' ? 'Create Invite Link' : 'Create User'}
		</button>
	{/snippet}
</SlideOver>

<!-- Edit User SlideOver -->
<SlideOver
	open={Boolean(editUser)}
	title={editUser ? `Edit ${editUser.username}` : 'Edit User'}
	subtitle="Update tier, roles, groups, account status, or set a replacement password."
	onClose={closeEditUser}
>
	{#if editUser}
		{@const effTier = effectiveTierOf(editUser)}
		{@const inhRoles = inheritedDelta(editUser.roles, editUser.effective_roles)}
		{@const inhGroups = inheritedDelta(editUser.groups, editUser.effective_groups)}
		<form id="halo-edit-user-form" class="space-y-4" onsubmit={handleEditUser}>
			{#if editError}
				<div
					class="rounded-[5px] border px-3 py-2 text-xs"
					style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
					role="alert"
				>
					{editError}
				</div>
			{/if}

			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="u-ed-name">Display Name</label>
					<input id="u-ed-name" class="input rounded-[3px]!" bind:value={editDisplayName} />
				</div>
				<div>
					<label class="label" for="u-ed-email">Email</label>
					<input id="u-ed-email" type="email" class="input rounded-[3px]!" bind:value={editEmail} />
				</div>
			</div>

			<div>
				<label class="label" for="u-ed-tier">Realm Admin Tier</label>
				<FilterableSelect
					id="u-ed-tier"
					value={editRealmRole}
					options={REALM_ROLE_OPTIONS}
					onchange={(v) => (editRealmRole = (v === 'admin' || v === 'owner' ? v : ''))}
				/>
				{#if effTier.viaRole && tierRank(effTier.tier) > tierRank(editRealmRole)}
					<p class="field-hint" role="note" style="color: var(--accent-text);">
						This user also inherits <strong>{effTier.tier}</strong> access via assigned roles.
					</p>
				{/if}
			</div>

			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="u-ed-roles">Roles</label>
					<FilterableMultiSelect
						id="u-ed-roles"
						mono
						allowCustom
						placeholder="Select or type role slug…"
						options={roleOptions}
						bind:selected={editRoles}
					/>
				</div>
				<div>
					<label class="label" for="u-ed-groups">Groups</label>
					<FilterableMultiSelect
						id="u-ed-groups"
						mono
						allowCustom
						placeholder="Select or type group slug…"
						options={groupOptions}
						bind:selected={editGroups}
					/>
				</div>
			</div>

			{#if inhRoles.length > 0 || inhGroups.length > 0}
				<div
					class="space-y-1.5 rounded-[5px] border p-2.5 text-xs"
					style="background: var(--bg-raised); border-color: var(--border);"
					role="note"
				>
					<div class="font-semibold" style="color: var(--text-secondary);">
						Effective Inherited Access
					</div>
					<div class="flex flex-wrap gap-1">
						{#each inhRoles as r (r)}
							<Badge variant="neutral" mono>{r}</Badge>
						{/each}
						{#each inhGroups as g (g)}
							<Badge variant="neutral" mono>@{g}</Badge>
						{/each}
					</div>
				</div>
			{/if}

			<div class="space-y-2.5 rounded-[5px] border p-3.5" style="border-color: var(--border);">
				<ToggleSwitch
					id="u-ed-ver"
					compact
					label="Email Verified"
					bind:checked={editEmailVerified}
				/>
				<ToggleSwitch
					id="u-ed-pwdis"
					compact
					label="Passwordless Mode (Disable Password Login)"
					bind:checked={editPasswordDisabled}
				/>
				<ToggleSwitch
					id="u-ed-dis"
					compact
					tone="danger"
					label="Disable Account"
					description="Blocks sign-in and invalidates access immediately."
					bind:checked={editDisabled}
				/>
			</div>

			<div>
				<label class="label" for="u-ed-pw">Set New Password (optional, min 12 chars)</label>
				<input
					id="u-ed-pw"
					type="password"
					autocomplete="new-password"
					class="input rounded-[3px]!"
					placeholder="Leave blank to keep existing password"
					bind:value={editNewPassword}
				/>
			</div>
		</form>
	{/if}

	{#snippet footer()}
		<button type="button" class="btn btn-secondary rounded-[3px]!" onclick={closeEditUser}>
			Cancel
		</button>
		<button type="submit" form="halo-edit-user-form" class="btn btn-primary rounded-[3px]!" disabled={editSaving}>
			<KeyRound class="h-4 w-4" />
			{editSaving ? 'Saving…' : 'Save Changes'}
		</button>
	{/snippet}
</SlideOver>

<!-- Mint Reset Link Modal -->
<Modal
	open={Boolean(resetTarget)}
	title="Mint Password Reset Link"
	subtitle={resetTarget ? `Generate a one-time recovery link for "${resetTarget.username}".` : ''}
	size="md"
	onClose={closeResetModal}
>
	<form id="halo-reset-link-form" class="space-y-4" onsubmit={handleMintResetLink}>
		{#if resetError}
			<div
				class="rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{resetError}
			</div>
		{/if}

		<div>
			<label class="label" for="u-rst-ttl">Expires In (minutes)</label>
			<input
				id="u-rst-ttl"
				type="number"
				min="5"
				max="1440"
				class="input rounded-[3px]! font-mono"
				bind:value={resetTtlMinutes}
			/>
			<p class="field-hint">Range: 5–1440 minutes (default 30).</p>
		</div>

		<div class="rounded-[5px] border p-3" style="border-color: var(--border);">
			<ToggleSwitch
				id="u-rst-mfa"
				compact
				tone="danger"
				label="Clear MFA & passkeys immediately"
				description="Immediately clears TOTP, recovery codes, and passkeys so the user can recover access."
				bind:checked={resetClearMfa}
			/>
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary rounded-[3px]!" onclick={closeResetModal}>
			Cancel
		</button>
		<button
			type="submit"
			form="halo-reset-link-form"
			class="btn btn-primary rounded-[3px]!"
			disabled={resetSaving}
		>
			<KeyRound class="h-4 w-4" />
			{resetSaving ? 'Generating…' : 'Generate Reset Link'}
		</button>
	{/snippet}
</Modal>

<!-- Shared One-Time Invite / Reset Link Reveal Modal -->
<Modal
	open={linkModalOpen && Boolean(linkModalUrl)}
	title={linkModalTitle || 'One-Time Link'}
	subtitle={linkModalSubtitle}
	size="md"
	onClose={clearLinkModal}
>
	<div class="space-y-4">
		<div
			class="flex items-start gap-2 rounded-[5px] border px-3 py-2.5 text-xs"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			role="alert"
		>
			<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
			<span>Copy this one-time link now — it cannot be viewed again after closing.</span>
		</div>

		{#if linkModalWarn}
			<div
				class="rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{linkModalWarn}
			</div>
		{/if}

		<div>
			<label class="label" for="reveal-onetime-link">Link URL</label>
			<div class="flex items-center gap-2">
				<input
					id="reveal-onetime-link"
					type="text"
					class="input rounded-[3px]! font-mono text-xs"
					readonly
					value={linkModalUrl ?? ''}
				/>
				<button
					type="button"
					class="btn btn-sm btn-primary rounded-[3px]! shrink-0"
					aria-label="Copy link"
					onclick={copyLink}
				>
					{#if copiedLink}
						<Check class="h-3.5 w-3.5" />
						Copied
					{:else}
						<Copy class="h-3.5 w-3.5" />
						Copy Link
					{/if}
				</button>
			</div>
			{#if linkModalUrl?.startsWith('/')}
				<p class="field-hint">Attach a site to this realm to include the hostname.</p>
			{/if}
		</div>

		{#if linkModalExpiry || linkModalNote}
			<div class="space-y-1 text-xs" style="color: var(--text-muted);">
				{#if linkModalExpiry}
					<div>Expires: {formatDateTime(linkModalExpiry)}</div>
				{/if}
				{#if linkModalNote}
					<div>{linkModalNote}</div>
				{/if}
			</div>
		{/if}
	</div>

	{#snippet footer()}
		<button type="button" class="btn btn-primary rounded-[3px]!" onclick={clearLinkModal}>
			I have copied this link
		</button>
	{/snippet}
</Modal>
