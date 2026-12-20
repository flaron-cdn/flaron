<script lang="ts">
	import { RefreshCw } from 'lucide-svelte';
	import { api, ApiError } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { formatDateTime } from '$lib/format';
	import { Badge, DataTable, FilterableSelect } from '$lib/components';
	import type { ColumnDef, SelectOption } from '$lib/components';
	import { unwrapList, type HaloAuditEntryDTO, type HaloRealmDTO } from '../haloTypes';

	interface Props {
		realms: HaloRealmDTO[];
	}

	let { realms }: Props = $props();

	type AuditRow = HaloAuditEntryDTO & { _key: string } & Record<string, unknown>;

	const EVENT_OPTIONS: SelectOption[] = [
		{ value: '', label: 'All Auth Events' },
		{ value: 'halo.login', label: 'Sign In' },
		{ value: 'halo.logout', label: 'Sign Out' },
		{ value: 'halo.signup', label: 'Registration / Signup' },
		{ value: 'halo.mfa', label: 'MFA / TOTP' },
		{ value: 'halo.passkey', label: 'Passkey (WebAuthn)' },
		{ value: 'halo.magic_link', label: 'Magic Link' },
		{ value: 'halo.reset', label: 'Password Reset' },
		{ value: 'halo.email_change', label: 'Email Change' },
		{ value: 'halo.revoke', label: 'Session Revocation' }
	];

	let filterRealm = $state('');
	let filterEvent = $state('');
	let loading = $state(false);
	let entries = $state<HaloAuditEntryDTO[]>([]);

	let realmOptions = $derived<SelectOption[]>([
		{ value: '', label: 'All Realms' },
		...realms.map((r) => ({ value: r.id, label: r.display_name, description: r.id }))
	]);

	let rows = $derived<AuditRow[]>(
		entries.map((e, idx) => ({
			...e,
			_key: e.id || `${e.timestamp}-${e.event ?? e.action ?? 'ev'}-${idx}`
		}))
	);

	const columns: ColumnDef<AuditRow>[] = [
		{
			key: 'timestamp',
			label: 'Time',
			sortable: true,
			sortValue: (r) => r.timestamp || ''
		},
		{
			key: 'event',
			label: 'Event',
			sortable: true,
			sortValue: (r) => r.event || r.action || ''
		},
		{
			key: 'realm_id',
			label: 'Realm',
			hideOnMobile: true
		},
		{
			key: 'actor',
			label: 'User / Actor'
		},
		{
			key: 'source_ip',
			label: 'IP & Detail',
			hideOnMobile: true
		},
		{
			key: 'outcome',
			label: 'Outcome',
			align: 'right'
		}
	];

	let seq = 0;
	async function loadAudit() {
		const cur = ++seq;
		loading = true;
		try {
			const params = new URLSearchParams({ limit: '200' });
			if (filterRealm) params.set('realm_id', filterRealm);
			if (filterEvent) params.set('event', filterEvent);
			const res = await api.get<unknown>(`/api/v1/halo/audit?${params.toString()}`);
			if (cur !== seq) return;
			entries = unwrapList<HaloAuditEntryDTO>(res, 'entries');
		} catch (err) {
			if (cur !== seq) return;
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load auth audit log');
			entries = [];
		} finally {
			if (cur === seq) loading = false;
		}
	}

	$effect(() => {
		void filterRealm;
		void filterEvent;
		loadAudit();
	});

	function isFailure(row: AuditRow): boolean {
		const v = (row.outcome || row.result || '').toLowerCase();
		return v === 'failed' || v === 'failure' || v === 'denied' || v === 'error';
	}
</script>

<div class="space-y-4">
	<div class="flex flex-wrap items-center justify-between gap-3">
		<div class="flex flex-wrap items-center gap-2">
			<div class="w-56">
				<FilterableSelect
					size="sm"
					ariaLabel="Filter by realm"
					value={filterRealm}
					options={realmOptions}
					onchange={(v) => (filterRealm = v)}
				/>
			</div>
			<div class="w-56">
				<FilterableSelect
					size="sm"
					ariaLabel="Filter by event type"
					value={filterEvent}
					options={EVENT_OPTIONS}
					onchange={(v) => (filterEvent = v)}
				/>
			</div>
		</div>
		<button type="button" class="btn btn-sm btn-secondary" disabled={loading} onclick={loadAudit}>
			<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
			Refresh
		</button>
	</div>

	<DataTable
		{rows}
		{columns}
		rowKey={(r) => r._key}
		searchText={(r) =>
			`${r.event ?? ''} ${r.action ?? ''} ${r.realm_id ?? ''} ${r.user ?? ''} ${r.actor ?? ''} ${r.source_ip ?? ''} ${r.detail ?? ''}`}
		searchPlaceholder="Filter events by user, IP, or detail…"
		defaultSort="timestamp"
		defaultDir="desc"
		{loading}
		emptyTitle="No authentication events recorded yet"
		emptyDescription="Sign-ins, passkey enrollments, password resets, and session revocations will appear here."
	>
		{#snippet rowSnippet(row)}
			<td class="whitespace-nowrap px-4 py-3 font-mono text-xs" style="color: var(--text-muted);">
				{formatDateTime(row.timestamp)}
			</td>
			<td class="whitespace-nowrap px-4 py-3">
				<Badge variant="neutral" mono>{row.event || row.action || 'halo.event'}</Badge>
			</td>
			<td class="hidden whitespace-nowrap px-4 py-3 font-mono text-xs md:table-cell">
				{row.realm_id || row.resource || '—'}
			</td>
			<td class="px-4 py-3 font-mono text-xs" style="color: var(--text-primary);">
				{row.user || row.actor || '—'}
			</td>
			<td class="hidden px-4 py-3 text-xs md:table-cell" style="color: var(--text-muted);">
				{#if row.source_ip}
					<span class="font-mono">{row.source_ip}</span>
				{/if}
				{#if row.detail}
					<span class={row.source_ip ? 'ml-1.5' : ''}>{row.detail}</span>
				{/if}
				{#if !row.source_ip && !row.detail}
					—
				{/if}
			</td>
			<td class="whitespace-nowrap px-4 py-3 text-right">
				{#if isFailure(row)}
					<Badge variant="danger" dot>{row.outcome || row.result || 'Failed'}</Badge>
				{:else}
					<Badge variant="success" dot>{row.outcome || row.result || 'Success'}</Badge>
				{/if}
			</td>
		{/snippet}
	</DataTable>
</div>
