<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { Plus, Save, Trash2, Pencil, Sparkles } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DataTable,
		DirtyGuard,
		DurationInput,
		FilterableSelect,
		Modal,
		PageHeader,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SelectOption } from '$lib/components';
	import type {
		DNSRecord,
		DNSZone,
		EdgeNode,
		GeoRoutingRule,
		GeoTarget,
		NameserverGroup
	} from '$lib/types';

	type RecordRow = DNSRecord & Record<string, unknown> & { _rowKey: string };

	const RECORD_TYPE_OPTIONS: SelectOption[] = [
		{ value: 'A', label: 'A — IPv4 Address', description: 'Points hostname to an IPv4 address (e.g. 192.0.2.10)' },
		{ value: 'AAAA', label: 'AAAA — IPv6 Address', description: 'Points hostname to an IPv6 address (e.g. 2001:db8::10)' },
		{ value: 'CNAME', label: 'CNAME — Alias', description: 'Aliases this hostname to another canonical hostname' },
		{ value: 'DYNA', label: 'DYNA — Geo-Routed Record', description: 'Smart record answering with the nearest healthy edge node' },
		{ value: 'MX', label: 'MX — Mail Server', description: 'Routes incoming email with priority and exchange host' },
		{ value: 'TXT', label: 'TXT — Text / SPF / Verification', description: 'Arbitrary text for SPF, DKIM, DMARC, or domain verification' },
		{ value: 'SRV', label: 'SRV — Service Locator', description: 'Specifies host, port, priority, and weight for a service' },
		{ value: 'NS', label: 'NS — Subzone Nameserver', description: 'Delegates a subdomain to external authoritative nameservers' }
	];

	const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'NS', 'DYNA'] as const;

	const CONTINENT_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Any Continent' },
		{ value: 'AF', label: 'Africa', badge: 'AF' },
		{ value: 'AN', label: 'Antarctica', badge: 'AN' },
		{ value: 'AS', label: 'Asia', badge: 'AS' },
		{ value: 'EU', label: 'Europe', badge: 'EU' },
		{ value: 'NA', label: 'North America', badge: 'NA' },
		{ value: 'OC', label: 'Oceania', badge: 'OC' },
		{ value: 'SA', label: 'South America', badge: 'SA' }
	];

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
	let edges = $state<EdgeNode[]>([]);
	let loading = $state(true);
	let notFound = $state(false);
	let savingZone = $state(false);
	let zoneSettingsOpen = $state(false);

	// Zone edit state
	let primaryNs = $state('');
	let adminEmail = $state('');
	let refresh = $state(3600);
	let retry = $state(900);
	let expire = $state(1209600);
	let minTtl = $state(300);
	let defaultTtl = $state(0);
	let defaultDatacenter = $state('');
	let geoOverrideEnabled = $state(false);
	let geoOverrideDefaultDc = $state('');
	let geoOverrideRules = $state<GeoRoutingRule[]>([]);
	let nsGroup = $state('');
	let nameserversText = $state('');
	let zoneInitialSnapshot = $state('');

	let datacenterOptions = $derived<SelectOption[]>([
		{ value: '', label: 'Inherit Global Default' },
		...edges.map((e) => ({
			value: e.id,
			label: e.id,
			description: [e.location, e.country, e.continent].filter(Boolean).join(' · ') || undefined
		}))
	]);

	let nsGroupOptions = $derived<SelectOption[]>([
		{ value: '', label: 'None (use custom nameservers)' },
		...nsGroups.map((g) => ({
			value: g.name,
			label: g.name,
			description: g.nameservers.join(', '),
			badge: `${g.nameservers.length} NS`
		}))
	]);

	function buildZonePayload() {
		return {
			primary_ns: primaryNs.trim(),
			admin_email: adminEmail.trim(),
			refresh: Number(refresh) || 0,
			retry: Number(retry) || 0,
			expire: Number(expire) || 0,
			min_ttl: Number(minTtl) || 0,
			default_ttl: Math.max(0, Number(defaultTtl) || 0),
			default_datacenter: defaultDatacenter.trim(),
			geo_routing_override: geoOverrideEnabled
				? {
						default_datacenter: geoOverrideDefaultDc.trim() || defaultDatacenter.trim(),
						rules: geoOverrideRules
							.filter((r) => r.datacenter.trim() !== '')
							.map((r, idx) => ({
								continent: (r.continent ?? '').trim().toUpperCase(),
								country: (r.country ?? '').trim().toUpperCase(),
								datacenter: r.datacenter.trim(),
								priority: Number(r.priority) || (idx + 1) * 10
							}))
					}
				: null,
			nameserver_group: nsGroup.trim(),
			nameservers: nsGroup.trim() ? [] : splitLinesOrCommas(nameserversText)
		};
	}

	function zoneSnapshot() {
		return JSON.stringify(buildZonePayload());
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
		defaultTtl = z.default_ttl ?? 0;
		defaultDatacenter = z.default_datacenter ?? '';
		if (z.geo_routing_override && ((z.geo_routing_override.rules?.length ?? 0) > 0 || z.geo_routing_override.default_datacenter)) {
			geoOverrideEnabled = true;
			geoOverrideDefaultDc = z.geo_routing_override.default_datacenter ?? '';
			geoOverrideRules = (z.geo_routing_override.rules ?? []).map((r) => ({
				continent: r.continent ?? '',
				country: r.country ?? '',
				datacenter: r.datacenter ?? '',
				priority: r.priority ?? 10
			}));
		} else {
			geoOverrideEnabled = false;
			geoOverrideDefaultDc = '';
			geoOverrideRules = [];
		}
		nsGroup = z.nameserver_group ?? '';
		nameserversText = joinLines(z.nameservers);
		zoneInitialSnapshot = zoneSnapshot();
	}

	function addZoneGeoRule() {
		const nextPriority = (geoOverrideRules.length + 1) * 10;
		geoOverrideRules = [
			...geoOverrideRules,
			{ continent: '', country: '', datacenter: edges[0]?.id ?? '', priority: nextPriority }
		];
	}

	function removeZoneGeoRule(index: number) {
		geoOverrideRules = geoOverrideRules.filter((_, i) => i !== index);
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
	let recDynaMode = $state<'auto' | 'custom'>('auto');
	let recDynaTargets = $state<EditableGeoTarget[]>([]);
	let recDynaFallback = $state('');

	async function loadAll() {
		loading = true;
		notFound = false;
		try {
			const [z, recs, groups, edgeList] = await Promise.all([
				api.get<DNSZone>(`/api/v1/dns/zones/${enc(zoneName)}`),
				api.get<DNSRecord[]>(`/api/v1/dns/zones/${enc(zoneName)}/records`),
				api.get<NameserverGroup[]>('/api/v1/nameservers').catch(() => [] as NameserverGroup[]),
				api.get<EdgeNode[]>('/api/v1/edges').catch(() => [] as EdgeNode[])
			]);
			edges = edgeList ?? [];
			applyZone(z);
			records = (recs ?? []).map((r, idx) => ({
				...r,
				_rowKey: `${r.name}|${r.type}|${r.id || ''}|${idx}`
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
			const updated = await api.patch<DNSZone>(
				`/api/v1/dns/zones/${enc(zoneName)}`,
				buildZonePayload()
			);
			applyZone(updated);
			toastStore.success(`Zone "${zoneName}" SOA, nameserver, and geo settings saved.`);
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
			confirmLabel: 'Delete Zone',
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
		recTtl = zone?.default_ttl || zone?.min_ttl || 300;
		recValue = '';
		recPriority = 10;
		recExchange = '';
		recWeight = 10;
		recPort = 443;
		recTarget = '';
		recDynaMode = 'auto';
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
		recDynaMode = isAutoManagedDyna(r) ? 'auto' : 'custom';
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
			if (recDynaMode === 'auto') {
				base.dyna = { targets: [], fallback_ips: [] };
			} else {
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
			}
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
		if (recType !== 'MX' && recType !== 'SRV' && recType !== 'DYNA' && !recValue.trim()) {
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
			confirmLabel: 'Delete Record',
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
			if (isAutoManagedDyna(r)) return 'Automatic nearest healthy edge node';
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
		{ key: 'value', label: 'Value / Target', sortValue: (r) => formatRdata(r) },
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
	<title>{zoneName} · DNS & Routing · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title={zoneName}
		monoTitle
		subtitle="Authoritative DNS resource records and zone SOA configuration."
		breadcrumbs={[
			{ label: 'DNS & Routing', href: '/dns' },
			{ label: zoneName }
		]}
	>
		{#snippet badges()}
			{#if zone?.serial}
				<Badge variant="neutral" mono>SOA #{zone.serial}</Badge>
			{/if}
			{#if zone?.nameserver_group}
				<Badge variant="neutral" mono>NS Group: {zone.nameserver_group}</Badge>
			{/if}
			{#if zone?.default_ttl && zone.default_ttl > 0}
				<Badge variant="neutral" mono>Default TTL: {zone.default_ttl}s</Badge>
			{/if}
			{#if zone?.default_datacenter}
				<Badge variant="primary" mono>Fallback DC: {zone.default_datacenter}</Badge>
			{/if}
			{#if zone?.geo_routing_override}
				<Badge variant="primary">Custom Geo Policy ({zone.geo_routing_override.rules?.length ?? 0})</Badge>
			{/if}
		{/snippet}
		{#snippet actions()}
			{#if !loading && !notFound}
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
			{/if}
		{/snippet}
	</PageHeader>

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
		<CollapsibleSection
			title="Zone SOA, Nameservers & Geo Defaults"
			subtitle="Configure authoritative nameservers, SOA timers, per-zone default TTL, fallback datacenter, and optional Geo-Routing policy override."
			summary={[
				nsGroup ? `NS Group: ${nsGroup}` : `${splitLinesOrCommas(nameserversText).length} custom NS`,
				defaultTtl > 0 ? `TTL ${defaultTtl}s` : '',
				geoOverrideEnabled ? `Geo Override (${geoOverrideRules.length})` : defaultDatacenter ? `DC: ${defaultDatacenter}` : ''
			]
				.filter(Boolean)
				.join(' · ')}
			bind:open={zoneSettingsOpen}
		>
			{#snippet actions()}
				{#if zoneSettingsOpen}
					<button
						type="button"
						class="btn btn-sm btn-primary"
						disabled={savingZone || !zoneDirty}
						onclick={handleSaveZone}
					>
						<Save class="h-3.5 w-3.5" />
						{savingZone ? 'Saving…' : 'Save Zone'}
					</button>
				{/if}
			{/snippet}

			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
					<div>
						<label class="label" for="edit-primary-ns">Primary NS (SOA)</label>
						<input id="edit-primary-ns" class="input font-mono" bind:value={primaryNs} />
					</div>
					<div>
						<label class="label" for="edit-admin-email">Hostmaster Email (SOA)</label>
						<input id="edit-admin-email" class="input font-mono" bind:value={adminEmail} />
					</div>
					<div>
						<label class="label" for="edit-ns-group">Nameserver Group</label>
						<FilterableSelect
							id="edit-ns-group"
							options={nsGroupOptions}
							bind:value={nsGroup}
						/>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
					<DurationInput id="edit-refresh" label="Refresh" defaultUnit="h" bind:value={refresh} />
					<DurationInput id="edit-retry" label="Retry" defaultUnit="m" bind:value={retry} />
					<DurationInput id="edit-expire" label="Expire" defaultUnit="d" bind:value={expire} />
					<DurationInput id="edit-minttl" label="Min TTL (SOA)" defaultUnit="m" bind:value={minTtl} />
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

				<!-- Per-Zone DNS & Geo-Routing Overrides -->
				<div class="space-y-4 border-t pt-4" style="border-color: var(--border);">
					<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
						Per-Zone TTL &amp; Geo-Routing Overrides
					</h3>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<DurationInput
							id="edit-default-ttl"
							label="Zone Default Record TTL"
							defaultUnit="m"
							min={0}
							hint="0 = inherit cluster default TTL from Settings."
							bind:value={defaultTtl}
						/>
						<div>
							<label class="label" for="edit-default-dc">Default Fallback Datacenter</label>
							<FilterableSelect
								id="edit-default-dc"
								mono
								allowCustom
								clearable
								customLabel="Use custom datacenter"
								placeholder="Inherit global Geo-Routing default"
								options={datacenterOptions}
								bind:value={defaultDatacenter}
							/>
							<p class="field-hint">Optional zone-level fallback edge node / datacenter for DYNA lookups.</p>
						</div>
					</div>

					<ToggleSwitch
						id="edit-geo-override"
						label="Override Global Geo-Routing Policy for This Zone"
						description="Define custom continent/country routing rules scoped exclusively to this DNS zone."
						compact
						bind:checked={geoOverrideEnabled}
					/>

					{#if geoOverrideEnabled}
						<div class="space-y-3 rounded-lg border p-3.5" style="border-color: var(--border); background: var(--bg-raised);">
							<div class="flex flex-wrap items-end justify-between gap-3">
								<div class="min-w-0 flex-1 max-w-sm">
									<label class="label" for="edit-geo-ov-dc">Override Fallback Datacenter</label>
									<FilterableSelect
										id="edit-geo-ov-dc"
										size="sm"
										mono
										allowCustom
										clearable
										options={datacenterOptions}
										placeholder="Fallback datacenter for unmatched regions"
										bind:value={geoOverrideDefaultDc}
									/>
								</div>
								<button type="button" class="btn btn-sm btn-secondary" onclick={addZoneGeoRule}>
									<Plus class="h-3.5 w-3.5" />
									Add Routing Rule
								</button>
							</div>

							{#if geoOverrideRules.length === 0}
								<p class="text-xs" style="color: var(--text-muted);">
									No per-zone rules added yet. Add a rule to route specific continents or countries to a preferred edge datacenter.
								</p>
							{:else}
								<div class="space-y-2">
									{#each geoOverrideRules as rule, idx (idx)}
										<div class="grid grid-cols-1 items-end gap-2 sm:grid-cols-12">
											<div class="sm:col-span-3">
												<label class="label" for="zgeo-cont-{idx}">Continent</label>
												<FilterableSelect
													id="zgeo-cont-{idx}"
													size="sm"
													options={CONTINENT_OPTIONS}
													bind:value={rule.continent}
												/>
											</div>
											<div class="sm:col-span-2">
												<label class="label" for="zgeo-ctry-{idx}">Country</label>
												<input
													id="zgeo-ctry-{idx}"
													class="input font-mono text-xs uppercase"
													maxlength="2"
													placeholder="US"
													bind:value={rule.country}
												/>
											</div>
											<div class="sm:col-span-4">
												<label class="label" for="zgeo-dc-{idx}">Target Datacenter</label>
												<FilterableSelect
													id="zgeo-dc-{idx}"
													size="sm"
													mono
													allowCustom
													options={datacenterOptions.filter((o) => o.value !== '')}
													placeholder="edge-eu-1"
													bind:value={rule.datacenter}
												/>
											</div>
											<div class="sm:col-span-2">
												<label class="label" for="zgeo-prio-{idx}">Priority</label>
												<input
													id="zgeo-prio-{idx}"
													type="number"
													class="input font-mono text-xs"
													bind:value={rule.priority}
												/>
											</div>
											<div class="text-right sm:col-span-1">
												<button
													type="button"
													class="btn btn-sm btn-danger-ghost !px-1.5"
													aria-label="Remove zone geo rule {idx + 1}"
													onclick={() => removeZoneGeoRule(idx)}
												>
													<Trash2 class="h-3.5 w-3.5" />
												</button>
											</div>
										</div>
									{/each}
								</div>
							{/if}
						</div>
					{/if}
				</div>
			</div>
		</CollapsibleSection>

		<DataTable
			rows={records}
			{columns}
			{facets}
			rowKey={(r) => r._rowKey}
			defaultSort="name"
			searchPlaceholder="Filter records by name, type, IP, exchange, or target…"
			searchText={(r) => [r.name, r.type, formatRdata(r)].join(' ')}
			emptyTitle="No DNS records in this zone"
			emptyDescription="Add standard A, AAAA, CNAME, MX, TXT, SRV, NS, or smart geo-routed DYNA records."
		>
			{#snippet emptyAction()}
				<button type="button" class="btn btn-primary" onclick={openCreateRecord}>
					<Plus class="h-4 w-4" />
					Add Your First Record
				</button>
			{/snippet}

			{#snippet rowSnippet(row)}
				<td class="px-4 py-3 font-mono text-xs font-semibold">{row.name}</td>
				<td class="px-4 py-3">
					<div class="flex items-center gap-1.5">
						<Badge variant="neutral" mono>{row.type}</Badge>
						{#if row.type === 'DYNA'}
							{#if isAutoManagedDyna(row)}
								<Badge variant="success">
									<Sparkles class="h-3 w-3" />
									Auto Geo-Routed
								</Badge>
							{:else}
								<Badge variant="warning">Custom Geo</Badge>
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
		? 'Sibling records with the same name and type are preserved safely.'
		: `Add a DNS record to ${zoneName}.`}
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

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-12">
			<div class="sm:col-span-4">
				<label class="label" for="rec-name">Host / Name</label>
				<input
					id="rec-name"
					class="input font-mono"
					placeholder="@ or www"
					disabled={Boolean(editingRecord)}
					required
					bind:value={recName}
				/>
				<p class="field-hint">Use <code>@</code> for the root domain.</p>
			</div>
			<div class="sm:col-span-5">
				<label class="label" for="rec-type">Record Type</label>
				<FilterableSelect
					id="rec-type"
					options={RECORD_TYPE_OPTIONS}
					disabled={Boolean(editingRecord)}
					bind:value={recType}
				/>
			</div>
			<div class="sm:col-span-3">
				<DurationInput id="rec-ttl" label="TTL" defaultUnit="s" min={1} bind:value={recTtl} />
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
					<label class="label" for="rec-mx-exch">Mail Exchange Hostname</label>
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
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2" role="radiogroup" aria-label="Geo-routing mode">
					<label
						class="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 transition-colors"
						style={recDynaMode === 'auto'
							? 'border-color: var(--accent); background: var(--accent-muted);'
							: 'border-color: var(--border); background: var(--bg-raised);'}
					>
						<input
							type="radio"
							name="dyna-mode"
							value="auto"
							class="mt-0.5"
							checked={recDynaMode === 'auto'}
							onchange={() => (recDynaMode = 'auto')}
						/>
						<span>
							<span class="block text-sm font-semibold">Automatic Edge Routing (Recommended)</span>
							<span class="mt-0.5 block text-xs" style="color: var(--text-muted);">
								Automatically answers with the closest healthy Flaron edge node using your cluster Geo-Routing policy.
							</span>
						</span>
					</label>

					<label
						class="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 transition-colors"
						style={recDynaMode === 'custom'
							? 'border-color: var(--accent); background: var(--accent-muted);'
							: 'border-color: var(--border); background: var(--bg-raised);'}
					>
						<input
							type="radio"
							name="dyna-mode"
							value="custom"
							class="mt-0.5"
							checked={recDynaMode === 'custom'}
							onchange={() => (recDynaMode = 'custom')}
						/>
						<span>
							<span class="block text-sm font-semibold">Custom Geo-Targets</span>
							<span class="mt-0.5 block text-xs" style="color: var(--text-muted);">
								Specify custom datacenter IP pools per continent/country plus fallback IPs.
							</span>
						</span>
					</label>
				</div>

				{#if recDynaMode === 'custom'}
					<div class="space-y-3">
						<div class="flex items-center justify-between">
							<span class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
								Custom Geo Targets ({recDynaTargets.length})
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
										Target #{i + 1}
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
										<label class="label" for="dyna-ctry-{i}">Countries (ISO-2)</label>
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
				{/if}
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
