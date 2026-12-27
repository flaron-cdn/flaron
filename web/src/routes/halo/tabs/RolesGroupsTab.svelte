<script lang="ts">
	import {
		AlertTriangle,
		FolderTree,
		Pencil,
		Plus,
		RefreshCw,
		ShieldAlert,
		ShieldCheck,
		Trash2
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import {
		Badge,
		DataTable,
		EmptyState,
		FilterableMultiSelect,
		FilterableSelect,
		Modal
	} from '$lib/components';
	import type { ColumnDef, SelectOption } from '$lib/components';
	import {
		unwrapList,
		type HaloGroupDefDTO,
		type HaloRealmDTO,
		type HaloRoleDefDTO,
		type HaloUserRecordDTO
	} from '../haloTypes';

	interface Props {
		realms: HaloRealmDTO[];
		selectedRealmId: string;
		onSelectRealm: (id: string) => void;
		onRefresh: () => Promise<void>;
	}

	let { realms, selectedRealmId, onSelectRealm, onRefresh }: Props = $props();

	type RoleRow = HaloRoleDefDTO & Record<string, unknown>;
	type GroupRow = HaloGroupDefDTO & Record<string, unknown>;

	const SLUG_RE = /^[a-z0-9][a-z0-9_.:-]{0,63}$/;

	let realm = $derived(realms.find((r) => r.id === selectedRealmId) ?? null);
	let realmOptions = $derived<SelectOption[]>(
		realms.map((r) => ({ value: r.id, label: r.display_name, description: r.id }))
	);

	let viewMode = $state<'roles' | 'groups'>('roles');
	let loading = $state(false);
	let roles = $state<HaloRoleDefDTO[]>([]);
	let groups = $state<HaloGroupDefDTO[]>([]);
	let users = $state<HaloUserRecordDTO[]>([]);
	let busyKey = $state<string | null>(null);

	// Role modal
	let roleModalOpen = $state(false);
	let editingRole = $state<HaloRoleDefDTO | null>(null);
	let roleName = $state('');
	let roleLabel = $state('');
	let roleDesc = $state('');
	let roleSaving = $state(false);
	let roleError = $state('');

	// Group modal
	let groupModalOpen = $state(false);
	let editingGroup = $state<HaloGroupDefDTO | null>(null);
	let groupName = $state('');
	let groupLabel = $state('');
	let groupDesc = $state('');
	let groupRoles = $state<string[]>([]);
	let groupIncluded = $state<string[]>([]);
	let groupSaving = $state(false);
	let groupError = $state('');

	let groupMap = $derived(new Map(groups.map((g) => [g.name, g])));
	let roleAdminSet = $derived(new Set(realm?.realm_admin_roles ?? []));
	let roleOwnerSet = $derived(new Set(realm?.realm_owner_roles ?? []));

	function computeEffectiveRolesForGroup(
		startName: string,
		override?: { name: string; roles: string[]; included_groups: string[] }
	): { roles: string[]; hasCycle: boolean } {
		const out = new Set<string>();
		let hasCycle = false;
		const visiting = new Set<string>();
		const visited = new Set<string>();

		function dfs(name: string) {
			if (visiting.has(name)) {
				hasCycle = true;
				return;
			}
			if (visited.has(name)) return;
			visiting.add(name);
			const def =
				override && override.name === name
					? override
					: groupMap.get(name);
			if (def) {
				for (const r of def.roles ?? []) {
					if (r) out.add(r);
				}
				for (const inc of def.included_groups ?? []) {
					if (inc) dfs(inc);
				}
			}
			visiting.delete(name);
			visited.add(name);
		}

		dfs(startName);
		return { roles: Array.from(out).sort(), hasCycle };
	}

	let roleMemberCounts = $derived.by(() => {
		const counts = new Map<string, number>();
		for (const u of users) {
			const effective = new Set<string>([
				...(u.roles ?? []),
				...(u.effective_roles ?? [])
			]);
			for (const r of effective) {
				counts.set(r, (counts.get(r) ?? 0) + 1);
			}
		}
		return counts;
	});

	let groupMemberCounts = $derived.by(() => {
		const counts = new Map<string, number>();
		for (const u of users) {
			const effective = new Set<string>([
				...(u.groups ?? []),
				...(u.effective_groups ?? [])
			]);
			for (const g of effective) {
				counts.set(g, (counts.get(g) ?? 0) + 1);
			}
		}
		return counts;
	});

	let roleSelectOptions = $derived<SelectOption[]>(
		roles.map((r) => ({
			value: r.name,
			label: r.label ? `${r.label} (${r.name})` : r.name,
			description: r.description || undefined
		}))
	);

	let includedGroupOptions = $derived<SelectOption[]>(
		groups
			.filter((g) => !editingGroup || g.name !== editingGroup.name)
			.map((g) => ({
				value: g.name,
				label: g.label ? `${g.label} (@${g.name})` : `@${g.name}`,
				description: g.description || undefined
			}))
	);

	let liveGroupPreview = $derived.by(() => {
		const name = editingGroup ? editingGroup.name : groupName.trim().toLowerCase() || '__draft__';
		return computeEffectiveRolesForGroup(name, {
			name,
			roles: groupRoles,
			included_groups: groupIncluded
		});
	});

	let roleRows = $derived(roles as RoleRow[]);
	let groupRows = $derived(groups as GroupRow[]);

	const roleColumns: ColumnDef<RoleRow>[] = [
		{
			key: 'name',
			label: 'Role',
			sortable: true,
			sortValue: (r) => `${r.name} ${r.label ?? ''}`.toLowerCase()
		},
		{ key: 'description', label: 'Description', hideOnMobile: true },
		{ key: 'members', label: 'Members', align: 'center' },
		{ key: 'delegation', label: 'Delegation', hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const groupColumns: ColumnDef<GroupRow>[] = [
		{
			key: 'name',
			label: 'Group',
			sortable: true,
			sortValue: (r) => `${r.name} ${r.label ?? ''}`.toLowerCase()
		},
		{ key: 'roles', label: 'Direct Roles' },
		{ key: 'included_groups', label: 'Inherits From', hideOnMobile: true },
		{ key: 'effective', label: 'Effective Roles', hideOnMobile: true },
		{ key: 'members', label: 'Members', align: 'center' },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	let loadSeq = 0;
	async function loadAll(realmId: string) {
		if (!realmId) {
			roles = [];
			groups = [];
			users = [];
			return;
		}
		const seq = ++loadSeq;
		loading = true;
		try {
			const [rRes, gRes, uRes] = await Promise.all([
				api.get<unknown>(`/api/v1/halo/realms/${enc(realmId)}/roles`).catch(() => []),
				api.get<unknown>(`/api/v1/halo/realms/${enc(realmId)}/groups`).catch(() => []),
				api.get<unknown>(`/api/v1/halo/realms/${enc(realmId)}/users`).catch(() => [])
			]);
			if (seq !== loadSeq) return;
			roles = unwrapList<HaloRoleDefDTO>(rRes, 'roles');
			groups = unwrapList<HaloGroupDefDTO>(gRes, 'groups');
			users = unwrapList<HaloUserRecordDTO>(uRes, 'users');
		} catch (err) {
			if (seq !== loadSeq) return;
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load roles and groups');
		} finally {
			if (seq === loadSeq) loading = false;
		}
	}

	let prevRealmId = '';
	$effect(() => {
		const rid = selectedRealmId;
		if (rid !== prevRealmId) {
			prevRealmId = rid;
			roleModalOpen = false;
			groupModalOpen = false;
			loadAll(rid);
		}
	});

	function openCreateRole() {
		editingRole = null;
		roleName = '';
		roleLabel = '';
		roleDesc = '';
		roleError = '';
		roleModalOpen = true;
	}

	function openEditRole(r: HaloRoleDefDTO) {
		editingRole = r;
		roleName = r.name;
		roleLabel = r.label || '';
		roleDesc = r.description || '';
		roleError = '';
		roleModalOpen = true;
	}

	async function handleSaveRole(e: SubmitEvent) {
		e.preventDefault();
		if (!selectedRealmId) return;
		roleError = '';
		const cleanName = editingRole ? editingRole.name : roleName.trim().toLowerCase();
		if (!SLUG_RE.test(cleanName)) {
			roleError = 'Role name must be a lowercase slug (letters, digits, dots, underscores, or hyphens).';
			return;
		}

		roleSaving = true;
		try {
			await api.put(`/api/v1/halo/realms/${enc(selectedRealmId)}/roles/${enc(cleanName)}`, {
				label: roleLabel.trim(),
				description: roleDesc.trim()
			});
			toastStore.success(editingRole ? `Updated role "${cleanName}".` : `Created role "${cleanName}".`);
			roleModalOpen = false;
			await Promise.all([loadAll(selectedRealmId), onRefresh()]);
		} catch (err) {
			roleError = err instanceof ApiError ? err.message : 'Failed to save role';
		} finally {
			roleSaving = false;
		}
	}

	async function handleDeleteRole(r: HaloRoleDefDTO) {
		const memberCount = roleMemberCounts.get(r.name) ?? 0;
		const groupRefCount = groups.filter((g) => (g.roles ?? []).includes(r.name)).length;
		const ok = await confirmStore.ask({
			title: `Delete Role "${r.name}"?`,
			message:
				memberCount > 0 || groupRefCount > 0
					? `Referenced by ${memberCount} user(s) and ${groupRefCount} group(s). Deleting removes it from the directory and from referencing groups (direct user assignments remain unchanged).`
					: `Removes role definition "${r.name}" from the realm directory.`,
			confirmLabel: 'Delete Role',
			danger: true
		});
		if (!ok) return;

		busyKey = `role:${r.name}`;
		try {
			await api.del(`/api/v1/halo/realms/${enc(selectedRealmId)}/roles/${enc(r.name)}`);
			toastStore.success(`Deleted role "${r.name}".`);
			await Promise.all([loadAll(selectedRealmId), onRefresh()]);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete role');
		} finally {
			busyKey = null;
		}
	}

	function openCreateGroup() {
		editingGroup = null;
		groupName = '';
		groupLabel = '';
		groupDesc = '';
		groupRoles = [];
		groupIncluded = [];
		groupError = '';
		groupModalOpen = true;
	}

	function openEditGroup(g: HaloGroupDefDTO) {
		editingGroup = g;
		groupName = g.name;
		groupLabel = g.label || '';
		groupDesc = g.description || '';
		groupRoles = [...(g.roles ?? [])];
		groupIncluded = [...(g.included_groups ?? [])];
		groupError = '';
		groupModalOpen = true;
	}

	async function handleSaveGroup(e: SubmitEvent) {
		e.preventDefault();
		if (!selectedRealmId) return;
		groupError = '';
		const cleanName = editingGroup ? editingGroup.name : groupName.trim().toLowerCase();
		if (!SLUG_RE.test(cleanName)) {
			groupError = 'Group name must be a lowercase slug (letters, digits, dots, underscores, or hyphens).';
			return;
		}
		if (liveGroupPreview.hasCycle) {
			groupError = 'Group inheritance contains a cycle. Remove the circular included group before saving.';
			return;
		}

		groupSaving = true;
		try {
			await api.put(`/api/v1/halo/realms/${enc(selectedRealmId)}/groups/${enc(cleanName)}`, {
				label: groupLabel.trim(),
				description: groupDesc.trim(),
				roles: [...groupRoles],
				included_groups: [...groupIncluded]
			});
			toastStore.success(editingGroup ? `Updated group "@${cleanName}".` : `Created group "@${cleanName}".`);
			groupModalOpen = false;
			await Promise.all([loadAll(selectedRealmId), onRefresh()]);
		} catch (err) {
			groupError = err instanceof ApiError ? err.message : 'Failed to save group';
		} finally {
			groupSaving = false;
		}
	}

	async function handleDeleteGroup(g: HaloGroupDefDTO) {
		const memberCount = groupMemberCounts.get(g.name) ?? 0;
		const parentRefCount = groups.filter((o) => (o.included_groups ?? []).includes(g.name)).length;
		const ok = await confirmStore.ask({
			title: `Delete Group "@${g.name}"?`,
			message:
				memberCount > 0 || parentRefCount > 0
					? `Referenced by ${memberCount} user(s) and ${parentRefCount} parent group(s). Deleting removes it from the directory and from referencing parent groups (direct user assignments remain unchanged).`
					: `Removes group definition "@${g.name}" from the realm directory.`,
			confirmLabel: 'Delete Group',
			danger: true
		});
		if (!ok) return;

		busyKey = `group:${g.name}`;
		try {
			await api.del(`/api/v1/halo/realms/${enc(selectedRealmId)}/groups/${enc(g.name)}`);
			toastStore.success(`Deleted group "@${g.name}".`);
			await Promise.all([loadAll(selectedRealmId), onRefresh()]);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete group');
		} finally {
			busyKey = null;
		}
	}
</script>

{#if realms.length === 0}
	<div class="card rounded-[5px]! p-6">
		<EmptyState
			title="Create a realm first"
			description="Roles and groups belong to a Halo identity realm. Create a realm to configure structured permissions and inheritance."
		>
			{#snippet icon()}
				<FolderTree class="h-6 w-6" />
			{/snippet}
		</EmptyState>
	</div>
{:else}
	<div class="space-y-4">
		<!-- Toolbar -->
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
					aria-label="Roles or Groups directory"
				>
					<button
						type="button"
						class="rounded-[3px] px-3 py-1 text-xs font-medium"
						style={viewMode === 'roles'
							? 'background: var(--accent); color: var(--on-accent);'
							: 'color: var(--text-secondary);'}
						aria-pressed={viewMode === 'roles'}
						onclick={() => (viewMode = 'roles')}
					>
						Roles ({roles.length})
					</button>
					<button
						type="button"
						class="rounded-[3px] px-3 py-1 text-xs font-medium"
						style={viewMode === 'groups'
							? 'background: var(--accent); color: var(--on-accent);'
							: 'color: var(--text-secondary);'}
						aria-pressed={viewMode === 'groups'}
						onclick={() => (viewMode = 'groups')}
					>
						Groups ({groups.length})
					</button>
				</div>
			</div>

			<div class="flex items-center gap-2">
				<button
					type="button"
					class="btn btn-sm btn-secondary rounded-[3px]!"
					disabled={loading}
					onclick={() => loadAll(selectedRealmId)}
				>
					<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
					Refresh
				</button>
				{#if viewMode === 'roles'}
					<button type="button" class="btn btn-sm btn-primary rounded-[3px]!" onclick={openCreateRole}>
						<Plus class="h-3.5 w-3.5" />
						Add Role
					</button>
				{:else}
					<button type="button" class="btn btn-sm btn-primary rounded-[3px]!" onclick={openCreateGroup}>
						<Plus class="h-3.5 w-3.5" />
						Add Group
					</button>
				{/if}
			</div>
		</div>

		{#if viewMode === 'roles'}
			<DataTable
				rows={roleRows}
				columns={roleColumns}
				rowKey={(r) => r.name}
				searchText={(r) => `${r.name} ${r.label ?? ''} ${r.description ?? ''}`}
				searchPlaceholder="Search roles by name, label, or description…"
				defaultSort="name"
				{loading}
				emptyTitle="No role definitions yet"
				emptyDescription="Define structured roles for autocomplete in users, invites, and OIDC policies."
			>
				{#snippet emptyAction()}
					<button type="button" class="btn btn-primary rounded-[3px]!" onclick={openCreateRole}>
						<Plus class="h-4 w-4" />
						Add Role
					</button>
				{/snippet}

				{#snippet rowSnippet(row)}
					{@const count = roleMemberCounts.get(row.name) ?? 0}
					{@const isOwnerRole = roleOwnerSet.has(row.name)}
					{@const isAdminRole = roleAdminSet.has(row.name)}
					<td class="px-4 py-3">
						<div class="font-mono text-xs font-semibold" style="color: var(--text-primary);">
							{row.name}
						</div>
						{#if row.label}
							<div class="text-xs" style="color: var(--text-muted);">{row.label}</div>
						{/if}
					</td>
					<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-secondary);">
						{row.description || '—'}
					</td>
					<td class="px-4 py-3 text-center">
						<Badge variant={count > 0 ? 'primary' : 'neutral'}>{count}</Badge>
					</td>
					<td class="hidden px-4 py-3 md:table-cell">
						{#if isOwnerRole}
							<Badge variant="primary">Owner</Badge>
						{:else if isAdminRole}
							<Badge variant="warning">Admin</Badge>
						{:else}
							<span class="text-xs" style="color: var(--text-muted);">—</span>
						{/if}
					</td>
					<td class="px-4 py-3 text-right">
						<div class="inline-flex items-center justify-end gap-1">
							<button
								type="button"
								class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
								title="Edit role"
								aria-label="Edit role {row.name}"
								onclick={() => openEditRole(row)}
							>
								<Pencil class="h-3.5 w-3.5" />
							</button>
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost rounded-[3px]! px-2! py-1! text-xs"
								disabled={busyKey === `role:${row.name}`}
								title="Delete role"
								aria-label="Delete role {row.name}"
								onclick={() => handleDeleteRole(row)}
							>
								<Trash2 class="h-3.5 w-3.5" />
							</button>
						</div>
					</td>
				{/snippet}
			</DataTable>
		{:else}
			<DataTable
				rows={groupRows}
				columns={groupColumns}
				rowKey={(r) => r.name}
				searchText={(r) =>
					`${r.name} ${r.label ?? ''} ${(r.roles ?? []).join(' ')} ${(r.included_groups ?? []).join(' ')}`}
				searchPlaceholder="Search groups by name, role, or inherited group…"
				defaultSort="name"
				{loading}
				emptyTitle="No group definitions yet"
				emptyDescription="Bundle roles into groups with optional inheritance for clean, composable access control."
			>
				{#snippet emptyAction()}
					<button type="button" class="btn btn-primary rounded-[3px]!" onclick={openCreateGroup}>
						<Plus class="h-4 w-4" />
						Add Group
					</button>
				{/snippet}

				{#snippet rowSnippet(row)}
					{@const directRoles = row.roles ?? []}
					{@const incGroups = row.included_groups ?? []}
					{@const eff = computeEffectiveRolesForGroup(row.name)}
					{@const count = groupMemberCounts.get(row.name) ?? 0}
					<td class="px-4 py-3">
						<div class="font-mono text-xs font-semibold" style="color: var(--text-primary);">
							@{row.name}
						</div>
						{#if row.label}
							<div class="text-xs" style="color: var(--text-muted);">{row.label}</div>
						{/if}
					</td>
					<td class="px-4 py-3">
						<div class="flex flex-wrap gap-1">
							{#each directRoles.slice(0, 3) as r (r)}
								<Badge variant="primary" mono>{r}</Badge>
							{/each}
							{#if directRoles.length > 3}
								<span
									class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 font-mono text-[11px] font-medium"
									style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
									title={directRoles.join(', ')}
								>
									+{directRoles.length - 3}
								</span>
							{/if}
							{#if directRoles.length === 0}
								<span class="text-xs" style="color: var(--text-muted);">—</span>
							{/if}
						</div>
					</td>
					<td class="hidden px-4 py-3 md:table-cell">
						<div class="flex flex-wrap gap-1">
							{#each incGroups as inc (inc)}
								<Badge variant="neutral" mono>@{inc}</Badge>
							{/each}
							{#if incGroups.length === 0}
								<span class="text-xs" style="color: var(--text-muted);">—</span>
							{/if}
						</div>
					</td>
					<td class="hidden px-4 py-3 md:table-cell">
						<div class="flex flex-wrap gap-1" title={eff.roles.join(', ')}>
							{#each eff.roles.slice(0, 3) as r (r)}
								<Badge variant="neutral" mono>{r}</Badge>
							{/each}
							{#if eff.roles.length > 3}
								<span
									class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 font-mono text-[11px] font-medium"
									style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
									title={eff.roles.join(', ')}
								>
									+{eff.roles.length - 3}
								</span>
							{/if}
							{#if eff.roles.length === 0}
								<span class="text-xs" style="color: var(--text-muted);">—</span>
							{/if}
						</div>
					</td>
					<td class="px-4 py-3 text-center">
						<Badge variant={count > 0 ? 'primary' : 'neutral'}>{count}</Badge>
					</td>
					<td class="px-4 py-3 text-right">
						<div class="inline-flex items-center justify-end gap-1">
							<button
								type="button"
								class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
								title="Edit group"
								aria-label="Edit group {row.name}"
								onclick={() => openEditGroup(row)}
							>
								<Pencil class="h-3.5 w-3.5" />
							</button>
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost rounded-[3px]! px-2! py-1! text-xs"
								disabled={busyKey === `group:${row.name}`}
								title="Delete group"
								aria-label="Delete group {row.name}"
								onclick={() => handleDeleteGroup(row)}
							>
								<Trash2 class="h-3.5 w-3.5" />
							</button>
						</div>
					</td>
				{/snippet}
			</DataTable>
		{/if}
	</div>
{/if}

<!-- Create / Edit Role Modal -->
<Modal
	open={roleModalOpen}
	title={editingRole ? `Edit Role · ${editingRole.name}` : 'Add Role Definition'}
	subtitle="Roles appear in JWTs, OIDC claims, and delegated admin pickers."
	size="md"
	onClose={() => (roleModalOpen = false)}
>
	<form id="halo-role-form" class="space-y-4" onsubmit={handleSaveRole}>
		{#if roleError}
			<div
				class="flex items-start gap-2 rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				<ShieldAlert class="mt-0.5 h-3.5 w-3.5 shrink-0" />
				<span>{roleError}</span>
			</div>
		{/if}

		<div>
			<label class="label" for="role-name">Name</label>
			<input
				id="role-name"
				class="input rounded-[3px]! font-mono"
				placeholder="editor"
				required
				disabled={Boolean(editingRole)}
				bind:value={roleName}
			/>
			<p class="field-hint">
				{editingRole ? 'Role identifier cannot be renamed.' : 'Lowercase slug used in JWTs and OIDC claims.'}
			</p>
		</div>

		<div>
			<label class="label" for="role-label">Label</label>
			<input id="role-label" class="input rounded-[3px]!" placeholder="Content Editor" bind:value={roleLabel} />
		</div>

		<div>
			<label class="label" for="role-desc">Description</label>
			<textarea
				id="role-desc"
				rows="2"
				class="textarea rounded-[3px]!"
				placeholder="Can edit and publish site content."
				bind:value={roleDesc}
			></textarea>
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary rounded-[3px]!" onclick={() => (roleModalOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="halo-role-form" class="btn btn-primary rounded-[3px]!" disabled={roleSaving}>
			{roleSaving ? 'Saving…' : editingRole ? 'Save Role' : 'Create Role'}
		</button>
	{/snippet}
</Modal>

<!-- Create / Edit Group Modal -->
<Modal
	open={groupModalOpen}
	title={editingGroup ? `Edit Group · @${editingGroup.name}` : 'Add Group Definition'}
	subtitle="Bundle direct roles and optionally inherit from other groups."
	size="md"
	onClose={() => (groupModalOpen = false)}
>
	<form id="halo-group-form" class="space-y-4" onsubmit={handleSaveGroup}>
		{#if groupError}
			<div
				class="flex items-start gap-2 rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				<ShieldAlert class="mt-0.5 h-3.5 w-3.5 shrink-0" />
				<span>{groupError}</span>
			</div>
		{/if}

		<div>
			<label class="label" for="group-name">Name</label>
			<input
				id="group-name"
				class="input rounded-[3px]! font-mono"
				placeholder="engineering"
				required
				disabled={Boolean(editingGroup)}
				bind:value={groupName}
			/>
			<p class="field-hint">
				{editingGroup ? 'Group identifier cannot be renamed.' : 'Lowercase slug (letters, digits, dots, underscores, or hyphens).'}
			</p>
		</div>

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="group-label">Label</label>
				<input id="group-label" class="input rounded-[3px]!" placeholder="Engineering" bind:value={groupLabel} />
			</div>
			<div>
				<label class="label" for="group-desc">Description</label>
				<input id="group-desc" class="input rounded-[3px]!" placeholder="Core engineering team" bind:value={groupDesc} />
			</div>
		</div>

		<div>
			<label class="label" for="group-roles">Direct Roles</label>
			<FilterableMultiSelect
				id="group-roles"
				mono
				allowCustom
				placeholder="Select or type role slug…"
				options={roleSelectOptions}
				bind:selected={groupRoles}
			/>
		</div>

		<div>
			<label class="label" for="group-included">Included Groups</label>
			<FilterableMultiSelect
				id="group-included"
				mono
				placeholder="Inherit roles from groups…"
				options={includedGroupOptions}
				bind:selected={groupIncluded}
			/>
		</div>

		<!-- Live Effective Roles Preview -->
		{#if liveGroupPreview.hasCycle}
			<div
				class="flex items-start gap-2 rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
				<span>Cycle detected in group inheritance. Remove the circular included group before saving.</span>
			</div>
		{:else}
			<div
				class="space-y-1.5 rounded-[5px] border p-2.5"
				style="background: var(--bg-raised); border-color: var(--border);"
				role="note"
			>
				<div class="flex items-center gap-1.5 text-[11px] font-semibold" style="color: var(--text-secondary);">
					<ShieldCheck class="h-3.5 w-3.5" style="color: var(--success-text);" />
					<span>Effective Roles Preview ({liveGroupPreview.roles.length})</span>
				</div>
				{#if liveGroupPreview.roles.length === 0}
					<p class="text-[11px]" style="color: var(--text-muted);">No roles granted yet.</p>
				{:else}
					<div class="flex flex-wrap gap-1">
						{#each liveGroupPreview.roles as r (r)}
							<Badge variant="primary" mono>{r}</Badge>
						{/each}
					</div>
				{/if}
			</div>
		{/if}
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary rounded-[3px]!" onclick={() => (groupModalOpen = false)}>
			Cancel
		</button>
		<button
			type="submit"
			form="halo-group-form"
			class="btn btn-primary rounded-[3px]!"
			disabled={groupSaving || liveGroupPreview.hasCycle}
		>
			{groupSaving ? 'Saving…' : editingGroup ? 'Save Group' : 'Create Group'}
		</button>
	{/snippet}
</Modal>
