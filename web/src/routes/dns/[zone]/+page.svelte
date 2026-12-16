<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import {
		ArrowLeft,
		Plus,
		Save,
		Trash2,
		Pencil,
		Settings2,
		Sparkles
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { joinLines, splitLinesOrCommas } from '$lib/format';
	import { Badge, DataTable, DirtyGuard, Modal } from '$lib/components';
	import type { ColumnDef, FacetChip } from '$lib/components';
	import type { DNSRecord, DNSZone, GeoTarget, NameserverGroup } from '$lib/types';

	type RecordRow = DNSRecord & Record<string, unknown>;

	const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'NS', 'DYNA'] as const;

	interface EditableGeoTarget {
		datacenter: string;
		ipsText: string;
		continentsText: string;
		countriesText: string;
	}

	let zoneName = $derived(decodeURIComponent(page.params.zone ?? ''));

	let zone = $state<DNSZone | null>(null);
	let records = $state<RecordRow[]>([]);
	let nsGroups = $state<NameserverGroup[]>([]);
	let loading = $state(true);
	let notFound = $state(false);
	let savingZone = $state(false);
	let showZoneSettings = $state(false);

	// Zone edit state
	let primaryNs = $state('');
	let adminEmail = $state('');
	let refresh = $state(3600);
	let retry = $state(900);
	let expire = $state(1209600);
	let minTtl = $state(300);
	let nsGroup = $state('');
	let nameserversText = $state('');
	let zoneInitialSnapshot = $state('');

	function zoneSnapshot() {
		return JSON.stringify({
			primary_ns: primaryNs.trim(),
			admin_email: adminEmail.trim(),
			refresh: Number(refresh) || 0,
			retry: Number(retry) || 0,
			expire: Number(expire) || 0,
			min_ttl: Number(minTtl) || 0,
			nameserver_group: nsGroup.trim(),
			nameservers: splitLinesOrCommas(nameserversText)
		});
	}

	let zoneDirty = $derived(zoneInitialSnapshot !== '' && zoneSnapshot() !== zoneInitialSnapshot);

	function applyZone(z: DNSZone) {
		zone = z;
		primaryNs = z.primary_ns ?? '';
		adminEmail = z.admin_email ?? '';
		refresh = z.refresh ?? 3600;
		retry = z.retry ?? 900;
		expire = z.expire ?? 1209600;
		minTtl = z.min_ttl ?? 300;
		nsGroup = z.nameserver_group ?? '';
		nameserversText = joinLines(z.nameservers);
		zoneInitialSnapshot = zoneSnapshot();
	}

	// Record create/edit modal state
	let recModalOpen = $state(false);
	let editingRecord = $state<RecordRow | null>(null);
	let savingRecord = $state(false);
	let recError = $state('');

	let recName = $state('@');
	let recType = $state<string>('A');
	let recTtl = $state(300);
	let recValue = $state('');
	let recPriority = $state(10);
	let recExchange = $state('');
	let recWeight = $state(0);
	let recPort = $state(443);
	let recTarget = $state('');
	let recDynaTargets = $state<EditableGeoTarget[]>([]);
	let recDynaFallback = $state('');

	async function loadAll() {
		loading = true;
		notFound = false;
		try {
			const [z, recs, groups] = await Promise.all([
				api.get<DNSZone>(`/api/v1/dns/zones/${enc(zoneName)}`),
				api.get<DNSRecord[]>(`/api/v1/dns/zones/${enc(zoneName)}/records`),
				api.get<NameserverGroup[]>('/api/v1/nameservers').catch(() => [] as NameserverGroup[])
			]);
			applyZone(z);
			records = (recs ?? []).map((r, idx) => ({
				...r,
				id: r.id || `${r.name}:${r.type}:${idx}`
			}));
			nsGroups = groups ?? [];
		} catch (err) {
			if (err instanceof ApiError && err.status === 404) {
				notFound = true;
			} else {
				toastStore.error(err instanceof ApiError ? err.message : 'Failed to load zone');
			}
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	async function handleSaveZone() {
		savingZone = true;
		try {
			const updated = await api.patch<DNSZone>(`/api/v1/dns/zones/${enc(zoneName)}`, {
				primary_ns: primaryNs.trim(),
				admin_email: adminEmail.trim(),
				refresh: Number(refresh),
				retry: Number(retry),
				expire: Number(expire),
				min_ttl: Number(minTtl),
				nameserver_group: nsGroup.trim(),
				nameservers: nsGroup.trim() ? [] : splitLinesOrCommas(nameserversText)
			});
			applyZone(updated);
			toastStore.success(`Zone "${zoneName}" SOA & nameserver settings saved.`);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update zone');
		} finally {
			savingZone = false;
		}
	}

	async function handleDeleteZone() {
		const ok = await confirmStore.ask({
			title: `Delete zone "${zoneName}"?`,
			message: 'This deletes the zone and every DNS record inside it.',
			confirmLabel: 'Delete zone',
			danger: true,
			requireText: zoneName
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/dns/zones/${enc(zoneName)}`);
			zoneInitialSnapshot = '';
			toastStore.success(`Deleted zone "${zoneName}".`);
			await goto('/dns');
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete zone');
		}
	}

	function openCreateRecord() {
		editingRecord = null;
		recError = '';
		recName = '@';
		recType = 'A';
		recTtl = zone?.min_ttl || 300;
		recValue = '';
		recPriority = 10;
		recExchange = '';
		recWeight = 10;
		recPort = 443;
		recTarget = '';
		recDynaTargets = [
			{ datacenter: 'us-east', ipsText: '', continentsText: 'NA', countriesText: '' }
		];
		recDynaFallback = '';
		recModalOpen = true;
	}

	function openEditRecord(r: RecordRow) {
		editingRecord = r;
		recError = '';
		recName = r.name;
		recType = r.type;
		recTtl = r.ttl ?? 300;
		recValue = r.value ?? '';
		recPriority = r.priority ?? 10;
		recExchange = r.exchange ?? '';
		recWeight = r.weight ?? 0;
		recPort = r.port ?? 443;
		recTarget = r.target ?? '';
		recDynaTargets = (r.dyna?.targets ?? []).map((t: GeoTarget) => ({
			datacenter: t.datacenter ?? '',
			ipsText: (t.ips ?? []).join(', '),
			continentsText: (t.continents ?? []).join(', '),
			countriesText: (t.countries ?? []).join(', ')
		}));
		if (recType === 'DYNA' && recDynaTargets.length === 0) {
			recDynaTargets = [{ datacenter: '', ipsText: '', continentsText: '', countriesText: '' }];
		}
		recDynaFallback = joinLines(r.dyna?.fallback_ips);
		recModalOpen = true;
	}

	function addDynaTarget() {
		recDynaTargets = [
			...recDynaTargets,
			{ datacenter: '', ipsText: '', continentsText: '', countriesText: '' }
		];
	}

	function removeDynaTarget(idx: number) {
		recDynaTargets = recDynaTargets.filter((_, i) => i !== idx);
	}

	function buildRecordPayload() {
		const base: Record<string, unknown> = {
			name: recName.trim() || '@',
			type: recType,
			ttl: Number(recTtl) || 300
		};
		if (recType === 'MX') {
			base.priority = Number(recPriority) || 0;
			base.exchange = recExchange.trim();
		} else if (recType === 'SRV') {
			base.priority = Number(recPriority) || 0;
			base.weight = Number(recWeight) || 0;
			base.port = Number(recPort) || 0;
			base.target = recTarget.trim();
		} else if (recType === 'DYNA') {
			base.dyna = {
				targets: recDynaTargets
					.filter((t) => t.datacenter.trim() !== '' || splitLinesOrCommas(t.ipsText).length > 0)
					.map((t) => ({
						datacenter: t.datacenter.trim(),
						ips: splitLinesOrCommas(t.ipsText),
						continents: splitLinesOrCommas(t.continentsText).map((s) => s.toUpperCase()),
						countries: splitLinesOrCommas(t.countriesText).map((s) => s.toUpperCase())
					})),
				fallback_ips: splitLinesOrCommas(recDynaFallback)
			};
		} else {
			base.value = recValue.trim();
		}
		return base;
	}

	function serializeOriginalRecord(r: RecordRow): Record<string, unknown> {
		const out: Record<string, unknown> = {
			name: r.name,
			type: r.type,
			ttl: r.ttl
		};
		if (r.type === 'MX') {
			out.priority = r.priority ?? 0;
			out.exchange = r.exchange ?? '';
		} else if (r.type === 'SRV') {
			out.priority = r.priority ?? 0;
			out.weight = r.weight ?? 0;
			out.port = r.port ?? 0;
			out.target = r.target ?? '';
		} else if (r.type === 'DYNA') {
			out.dyna = r.dyna;
		} else {
			out.value = r.value ?? '';
		}
		return out;
	}

	async function handleSaveRecord(e: SubmitEvent) {
		e.preventDefault();
		recError = '';
		const payload = buildRecordPayload();

		if (recType === 'MX' && !recExchange.trim()) {
			recError = 'MX exchange hostname is required.';
			return;
		}
		if (recType === 'SRV' && !recTarget.trim()) {
			recError = 'SRV target hostname is required.';
			return;
		}
		if (
			recType !== 'MX' &&
			recType !== 'SRV' &&
			recType !== 'DYNA' &&
			!recValue.trim()
		) {
			recError = `Record value is required for ${recType}.`;
			return;
		}

		savingRecord = true;
		try {
			if (editingRecord) {
				await api.put(
					`/api/v1/dns/zones/${enc(zoneName)}/records/${enc(editingRecord.name)}/${enc(editingRecord.type)}`,
					{
						...payload,
						match_id: editingRecord.id,
						old_record: serializeOriginalRecord(editingRecord)
					}
				);
				toastStore.success(`Updated ${recType} record for ${recName}.`);
			} else {
				await api.post(`/api/v1/dns/zones/${enc(zoneName)}/records`, payload);
				toastStore.success(`Created ${recType} record for ${recName}.`);
			}
			recModalOpen = false;
			await loadAll();
		} catch (err) {
			recError = err instanceof ApiError ? err.message : 'Failed to save DNS record';
		} finally {
			savingRecord = false;
		}
	}

	async function handleDeleteRecord(r: RecordRow) {
		const summary = formatRdata(r);
		const ok = await confirmStore.ask({
			title: `Delete ${r.type} record "${r.name}"?`,
			message: `Only this specific record (${summary}) will be deleted; sibling records with the same name and type are preserved.`,
			confirmLabel: 'Delete record',
			danger: true
		});
		if (!ok) return;

		try {
			const qs = r.id ? `?id=${enc(r.id)}` : '';
			await api.del(
				`/api/v1/dns/zones/${enc(zoneName)}/records/${enc(r.name)}/${enc(r.type)}${qs}`
			);
			toastStore.success(`Deleted ${r.type} record "${r.name}".`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete record');
		}
	}

	function formatRdata(r: RecordRow): string {
		if (r.type === 'MX') return `${r.priority ?? 0} ${r.exchange ?? ''}`;
		if (r.type === 'SRV')
			return `${r.priority ?? 0} ${r.weight ?? 0} ${r.port ?? 0} ${r.target ?? ''}`;
		if (r.type === 'DYNA') {
			const tCount = r.dyna?.targets?.length ?? 0;
			const fCount = r.dyna?.fallback_ips?.length ?? 0;
			const dcs = (r.dyna?.targets ?? []).map((t) => t.datacenter).filter(Boolean).join(', ');
			return `${tCount} geo target(s)${dcs ? ` [${dcs}]` : ''} · ${fCount} fallback IP(s)`;
		}
		return r.value ?? '';
	}

	function isAutoManagedDyna(r: RecordRow): boolean {
		if (r.type !== 'DYNA') return false;
		if (r.auto_managed !== undefined) return Boolean(r.auto_managed);
		return (r.dyna?.targets?.length ?? 0) === 0 && (r.dyna?.fallback_ips?.length ?? 0) === 0;
	}

	const columns: ColumnDef<RecordRow>[] = [
		{ key: 'name', label: 'Name', sortable: true },
		{ key: 'type', label: 'Type', sortable: true },
		{ key: 'value', label: 'RDATA / Value', sortValue: (r) => formatRdata(r) },
		{ key: 'ttl', label: 'TTL', sortable: true, hideOnMobile: true },
		{ key: 'actions', label: 'Actions', align: 'right' }
	];

	const facets: FacetChip<RecordRow>[] = RECORD_TYPES.map((t) => ({
		id: t,
		label: t,
		predicate: (r) => r.type === t
	}));
</script>

<svelte:head>
	<title>{zoneName} · DNS · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div class="flex items-center gap-3">
			<a href="/dns" class="btn btn-sm btn-secondary" aria-label="Back to DNS zones">
				<ArrowLeft class="h-4 w-4" />
			</a>
			<div>
				<div class="flex flex-wrap items-center gap-2">
					<h1 class="font-mono text-2xl font-bold tracking-tight">{zoneName}</h1>
					{#if zone?.serial}
						<Badge variant="neutral" mono>SOA #{zone.serial}</Badge>
					{/if}
					{#if zone?.nameserver_group}
						<Badge variant="primary" mono>NS Group: {zone.nameserver_group}</Badge>
					{/if}
				</div>
				<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
					Authoritative DNS zone &amp; resource records
				</p>
			</div>
		</div>

		{#if !loading && !notFound}
			<div class="flex flex-wrap items-center gap-2">
				<button
					type="button"
					class="btn btn-secondary"
					onclick={() => (showZoneSettings = !showZoneSettings)}
				>
					<Settings2 class="h-4 w-4" />
					{showZoneSettings ? 'Hide Zone SOA Settings' : 'Edit Zone / SOA'}
				</button>
				<button type="button" class="btn btn-primary" onclick={openCreateRecord}>
					<Plus class="h-4 w-4" />
					Add Record
				</button>
				{#if authStore.isAdmin}
					<button type="button" class="btn btn-danger-ghost" onclick={handleDeleteZone}>
						<Trash2 class="h-4 w-4" />
						Delete Zone
					</button>
				{/if}
			</div>
		{/if}
	</div>

	{#if loading}
		<div class="card p-6">
			<div class="h-40 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else if notFound}
		<div class="card p-8 text-center">
			<p class="text-base font-semibold">DNS zone "{zoneName}" was not found.</p>
			<a href="/dns" class="btn btn-secondary mt-4">Back to DNS Zones</a>
		</div>
	{:else}
		{#if showZoneSettings}
			<div class="card">
				<div class="card-header">
					<div>
						<h2 class="text-sm font-semibold">Zone SOA &amp; Nameserver Configuration</h2>
						<p class="text-xs" style="color: var(--text-muted);">
							Edit authoritative SOA timers and nameserver delegation.
						</p>
					</div>
					<button
						type="button"
						class="btn btn-sm btn-primary"
						disabled={savingZone || !zoneDirty}
						onclick={handleSaveZone}
					>
						<Save class="h-3.5 w-3.5" />
						{savingZone ? 'Saving…' : 'Save Zone Settings'}
					</button>
				</div>
				<div class="card-body space-y-4">
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
						<div>
							<label class="label" for="edit-primary-ns">Primary NS (MNAME)</label>
							<input id="edit-primary-ns" class="input font-mono" bind:value={primaryNs} />
						</div>
						<div>
							<label class="label" for="edit-admin-email">Admin Email (RNAME)</label>
							<input id="edit-admin-email" class="input font-mono" bind:value={adminEmail} />
						</div>
						<div>
							<label class="label" for="edit-ns-group">Nameserver Group</label>
							<select id="edit-ns-group" class="select" bind:value={nsGroup}>
								<option value="">None (use custom NS list)</option>
								{#each nsGroups as g (g.name)}
									<option value={g.name}>{g.name}</option>
								{/each}
							</select>
						</div>
					</div>

					<div class="grid grid-cols-2 gap-4 sm:grid-cols-4">
						<div>
							<label class="label" for="edit-refresh">Refresh (s)</label>
							<input id="edit-refresh" type="number" class="input font-mono" bind:value={refresh} />
						</div>
						<div>
							<label class="label" for="edit-retry">Retry (s)</label>
							<input id="edit-retry" type="number" class="input font-mono" bind:value={retry} />
						</div>
						<div>
							<label class="label" for="edit-expire">Expire (s)</label>
							<input id="edit-expire" type="number" class="input font-mono" bind:value={expire} />
						</div>
						<div>
							<label class="label" for="edit-minttl">Min TTL (s)</label>
							<input id="edit-minttl" type="number" class="input font-mono" bind:value={minTtl} />
						</div>
					</div>

					{#if !nsGroup}
						<div>
							<label class="label" for="edit-nameservers">Custom Nameservers</label>
							<textarea
								id="edit-nameservers"
								rows="2"
								class="textarea font-mono text-xs"
								placeholder="ns1.example.com&#10;ns2.example.com"
								bind:value={nameserversText}
							></textarea>
						</div>
					{/if}
				</div>
			</div>
		{/if}

		<DataTable
			rows={records}
			{columns}
			{facets}
			rowKey={(r) => r.id ?? `${r.name}:${r.type}:${formatRdata(r)}`}
			defaultSort="name"
			searchPlaceholder="Search records by name, type, IP, exchange, or target…"
			searchText={(r) => [r.name, r.type, formatRdata(r)].join(' ')}
			emptyTitle="No DNS records in this zone"
			emptyDescription="Add A, AAAA, CNAME, MX, TXT, SRV, NS, or GeoDNS DYNA records."
		>
			{#snippet rowSnippet(row)}
				<td class="px-4 py-3 font-mono text-xs font-semibold">{row.name}</td>
				<td class="px-4 py-3">
					<div class="flex items-center gap-1.5">
						<Badge variant={row.type === 'DYNA' ? 'primary' : 'neutral'} mono>{row.type}</Badge>
						{#if row.type === 'DYNA'}
							{#if isAutoManagedDyna(row)}
								<Badge variant="success">
									<Sparkles class="h-3 w-3" />
									Auto-managed
								</Badge>
							{:else}
								<Badge variant="warning">Custom</Badge>
							{/if}
						{/if}
					</div>
				</td>
				<td class="max-w-md px-4 py-3 font-mono text-xs" style="color: var(--text-secondary);">
					<span class="break-all">{formatRdata(row)}</span>
				</td>
				<td class="hidden px-4 py-3 font-mono text-xs md:table-cell" style="color: var(--text-muted);">
					{row.ttl}s
				</td>
				<td class="px-4 py-3 text-right">
					<div class="inline-flex items-center gap-1">
						<button
							type="button"
							class="btn btn-sm btn-ghost"
							aria-label="Edit {row.type} record {row.name}"
							onclick={() => openEditRecord(row)}
						>
							<Pencil class="h-3.5 w-3.5" />
							Edit
						</button>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							aria-label="Delete {row.type} record {row.name}"
							onclick={() => handleDeleteRecord(row)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</div>
				</td>
			{/snippet}
		</DataTable>

		<DirtyGuard
			dirty={zoneDirty}
			saving={savingZone}
			message="You have unsaved Zone SOA changes."
			onSave={handleSaveZone}
			onReset={() => zone && applyZone(zone)}
		/>
	{/if}
</div>

<Modal
	open={recModalOpen}
	title={editingRecord ? `Edit ${editingRecord.type} Record` : 'Add DNS Record'}
	subtitle={editingRecord
		? 'Multi-record safe edit: only this specific RDATA entry will be updated.'
		: `Add a resource record to ${zoneName}.`}
	size={recType === 'DYNA' ? 'xl' : 'lg'}
	onClose={() => (recModalOpen = false)}
>
	<form id="dns-record-form" class="space-y-4" onsubmit={handleSaveRecord}>
		{#if recError}
			<div
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{recError}
			</div>
		{/if}

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
			<div>
				<label class="label" for="rec-name">Record Name</label>
				<input
					id="rec-name"
					class="input font-mono"
					placeholder="@ or www"
					disabled={Boolean(editingRecord)}
					required
					bind:value={recName}
				/>
				<p class="field-hint">Use <code>@</code> for zone apex.</p>
			</div>
			<div>
				<label class="label" for="rec-type">Type</label>
				<select
					id="rec-type"
					class="select font-mono"
					disabled={Boolean(editingRecord)}
					bind:value={recType}
				>
					{#each RECORD_TYPES as t (t)}
						<option value={t}>{t}</option>
					{/each}
				</select>
			</div>
			<div>
				<label class="label" for="rec-ttl">TTL (seconds)</label>
				<input id="rec-ttl" type="number" min="1" class="input font-mono" bind:value={recTtl} />
			</div>
		</div>

		{#if recType === 'MX'}
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
				<div>
					<label class="label" for="rec-mx-prio">Priority</label>
					<input
						id="rec-mx-prio"
						type="number"
						min="0"
						max="65535"
						class="input font-mono"
						bind:value={recPriority}
					/>
				</div>
				<div class="sm:col-span-2">
					<label class="label" for="rec-mx-exch">Mail Exchange</label>
					<input
						id="rec-mx-exch"
						class="input font-mono"
						placeholder="mail.example.com"
						required
						bind:value={recExchange}
					/>
				</div>
			</div>
		{:else if recType === 'SRV'}
			<div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
				<div>
					<label class="label" for="rec-srv-prio">Priority</label>
					<input
						id="rec-srv-prio"
						type="number"
						min="0"
						max="65535"
						class="input font-mono"
						bind:value={recPriority}
					/>
				</div>
				<div>
					<label class="label" for="rec-srv-weight">Weight</label>
					<input
						id="rec-srv-weight"
						type="number"
						min="0"
						max="65535"
						class="input font-mono"
						bind:value={recWeight}
					/>
				</div>
				<div>
					<label class="label" for="rec-srv-port">Port</label>
					<input
						id="rec-srv-port"
						type="number"
						min="0"
						max="65535"
						class="input font-mono"
						bind:value={recPort}
					/>
				</div>
				<div>
					<label class="label" for="rec-srv-target">Target Host</label>
					<input
						id="rec-srv-target"
						class="input font-mono"
						placeholder="svc.example.com"
						required
						bind:value={recTarget}
					/>
				</div>
			</div>
		{:else if recType === 'DYNA'}
			<div class="space-y-4">
				<div
					class="flex items-center justify-between rounded-lg border px-3 py-2 text-xs"
					style="border-color: var(--border); background: var(--bg-raised);"
				>
					<span style="color: var(--text-secondary);">
						Configure custom GeoDNS targets per datacenter, or leave targets &amp; fallback empty for
						cluster auto-managed routing.
					</span>
					<button type="button" class="btn btn-sm btn-secondary" onclick={addDynaTarget}>
						<Plus class="h-3.5 w-3.5" />
						Add Target
					</button>
				</div>

				{#each recDynaTargets as target, i (i)}
					<div
						class="space-y-3 rounded-lg border p-3"
						style="border-color: var(--border); background: var(--bg-raised);"
					>
						<div class="flex items-center justify-between">
							<span class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
								Geo Target #{i + 1}
							</span>
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost"
								aria-label="Remove geo target {i + 1}"
								onclick={() => removeDynaTarget(i)}
							>
								<Trash2 class="h-3.5 w-3.5" />
							</button>
						</div>
						<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
							<div>
								<label class="label" for="dyna-dc-{i}">Datacenter</label>
								<input
									id="dyna-dc-{i}"
									class="input font-mono text-xs"
									placeholder="us-east"
									bind:value={target.datacenter}
								/>
							</div>
							<div>
								<label class="label" for="dyna-ips-{i}">IPs (comma-separated IPv4/IPv6)</label>
								<input
									id="dyna-ips-{i}"
									class="input font-mono text-xs"
									placeholder="192.0.2.10, 2001:db8::10"
									bind:value={target.ipsText}
								/>
							</div>
							<div>
								<label class="label" for="dyna-cont-{i}">Continents (ISO codes)</label>
								<input
									id="dyna-cont-{i}"
									class="input font-mono text-xs"
									placeholder="NA, EU, OC"
									bind:value={target.continentsText}
								/>
							</div>
							<div>
								<label class="label" for="dyna-ctry-{i}">Countries (ISO-3166 alpha-2)</label>
								<input
									id="dyna-ctry-{i}"
									class="input font-mono text-xs"
									placeholder="US, CA, AU"
									bind:value={target.countriesText}
								/>
							</div>
						</div>
					</div>
				{/each}

				<div>
					<label class="label" for="dyna-fallback">Fallback IPs (one per line or comma-separated)</label>
					<textarea
						id="dyna-fallback"
						rows="2"
						class="textarea font-mono text-xs"
						placeholder="198.51.100.1&#10;2001:db8::1"
						bind:value={recDynaFallback}
					></textarea>
				</div>
			</div>
		{:else}
			<div>
				<label class="label" for="rec-value">
					{recType === 'A'
						? 'IPv4 Address'
						: recType === 'AAAA'
							? 'IPv6 Address'
							: recType === 'CNAME'
								? 'Canonical Target Hostname'
								: recType === 'NS'
									? 'Delegated Nameserver Hostname'
									: 'TXT Record Content'}
				</label>
				{#if recType === 'TXT'}
					<textarea
						id="rec-value"
						rows="3"
						class="textarea font-mono text-xs"
						placeholder="v=spf1 include:_spf.example.com ~all"
						required
						bind:value={recValue}
					></textarea>
				{:else}
					<input
						id="rec-value"
						class="input font-mono"
						placeholder={recType === 'A'
							? '192.0.2.10'
							: recType === 'AAAA'
								? '2001:db8::10'
								: recType === 'NS'
									? 'ns1.sub.example.com'
									: 'target.example.com'}
						required
						bind:value={recValue}
					/>
				{/if}
			</div>
		{/if}
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (recModalOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="dns-record-form" class="btn btn-primary" disabled={savingRecord}>
			{savingRecord ? 'Saving…' : editingRecord ? 'Update Record' : 'Add Record'}
		</button>
	{/snippet}
</Modal>
