<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Sparkles,
		Plus,
		Trash2,
		Pencil,
		Play,
		Table2,
		Layers,
		CheckCircle2,
		XCircle
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { splitLinesOrCommas } from '$lib/format';
	import { Badge, DataTable, Modal } from '$lib/components';
	import type { ColumnDef } from '$lib/components';
	import type { AuroraMap, DomainConfig } from '$lib/types';

	const STATIC_FIELDS = [
		'path',
		'method',
		'host',
		'scheme',
		'query',
		'uri',
		'ip',
		'country',
		'continent',
		'tls_version',
		'time.hour',
		'time.weekday'
	] as const;

	// All 10 dynamic condition prefixes from internal/aurora/types.go
	const DYNAMIC_PREFIXES = [
		{ prefix: 'header.', placeholder: 'User-Agent', label: 'header.*' },
		{ prefix: 'query.', placeholder: 'token', label: 'query.*' },
		{ prefix: 'cookie.', placeholder: 'session_id', label: 'cookie.*' },
		{ prefix: 'map.', placeholder: 'blocked_ips', label: 'map.*' },
		{ prefix: 'jwt.', placeholder: 'sub', label: 'jwt.*' },
		{ prefix: 'session.', placeholder: 'user_id', label: 'session.*' },
		{ prefix: 'ctx.', placeholder: 'computed_sig', label: 'ctx.*' },
		{ prefix: 'kv.', placeholder: 'feature_flag', label: 'kv.*' },
		{ prefix: 'secret.', placeholder: 'api_key', label: 'secret.*' },
		{ prefix: 'body.json.', placeholder: 'user.role', label: 'body.json.*' }
	] as const;

	// All 16 operators from internal/aurora/types.go
	const OPERATORS = [
		'eq',
		'ne',
		'contains',
		'starts_with',
		'ends_with',
		'regex',
		'in',
		'not_in',
		'gt',
		'gte',
		'lt',
		'lte',
		'cidr',
		'exists',
		'not_exists',
		'map_lookup'
	] as const;

	// All 34 actions from internal/aurora/types.go
	const ACTION_GROUPS = [
		{
			group: 'Traffic & Response',
			actions: [
				'redirect',
				'rewrite',
				'route',
				'block',
				'respond',
				'set_header',
				'set_request_header',
				'remove_header',
				'set_cookie'
			]
		},
		{
			group: 'Crypto & Auth',
			actions: ['sign_jwt', 'compute_hmac', 'hash', 'encrypt_aes', 'decrypt_aes', 'random_bytes']
		},
		{
			group: 'Encoding & Parsing',
			actions: [
				'decode_json',
				'base64_encode',
				'base64_decode',
				'base32_encode',
				'base32_decode',
				'base36_encode',
				'base36_decode',
				'base62_encode',
				'base62_decode',
				'hex_encode',
				'hex_decode',
				'url_encode',
				'url_decode'
			]
		},
		{
			group: 'Identifiers & Time',
			actions: ['uuid', 'ulid', 'snowflake', 'nanoid', 'ksuid', 'timestamp']
		}
	] as const;

	interface WireCondition {
		field: string;
		operator: string;
		value: string;
		negate?: boolean;
	}

	interface WireAction {
		type: string;
		url?: string;
		status?: number;
		path?: string;
		headers?: Record<string, string>;
		header_names?: string[];
		body?: string;
		content_type?: string;
		target?: string;
		input?: string;
		output?: string;
		secret_key?: string;
		algorithm?: string;
		claims?: Record<string, string>;
		config?: Record<string, string>;
		length?: number;
	}

	interface WireRule extends Record<string, unknown> {
		id: string;
		name: string;
		position: number;
		enabled: boolean;
		conditions: WireCondition[];
		actions: WireAction[];
	}

	interface EditableCondition {
		fieldMode: string; // static field name OR dynamic prefix like 'header.'
		fieldSuffix: string;
		operator: string;
		value: string;
		negate: boolean;
	}

	interface EditableAction {
		type: string;
		url: string;
		status: number;
		path: string;
		headersText: string;
		headerNamesText: string;
		body: string;
		content_type: string;
		target: string;
		input: string;
		output: string;
		secret_key: string;
		algorithm: string;
		claimsText: string;
		configText: string;
		length: number;
	}

	interface SimulateResponse {
		matched: boolean;
		rule_id?: string;
		rule_name?: string;
		action?: string;
		action_params?: WireAction;
		evaluated_rules: number;
		evaluation_time_us: number;
		non_terminal_actions?: WireAction[];
	}

	type MapRow = AuroraMap & Record<string, unknown>;

	let domains = $state<DomainConfig[]>([]);
	let selectedDomain = $state('');
	let activeTab = $state<'rules' | 'maps' | 'simulator'>('rules');

	let rules = $state<WireRule[]>([]);
	let maps = $state<MapRow[]>([]);
	let loading = $state(true);

	// Rule Modal
	let ruleModalOpen = $state(false);
	let editingRule = $state<WireRule | null>(null);
	let savingRule = $state(false);
	let ruleError = $state('');

	let ruleId = $state('');
	let ruleName = $state('');
	let rulePosition = $state(10);
	let ruleEnabled = $state(true);
	let ruleConditions = $state<EditableCondition[]>([]);
	let ruleActions = $state<EditableAction[]>([]);

	// Map Modal
	let mapModalOpen = $state(false);
	let editingMap = $state<MapRow | null>(null);
	let savingMap = $state(false);
	let mapError = $state('');
	let mapName = $state('');
	let mapPairs = $state<{ key: string; value: string }[]>([]);

	// Simulator state
	let simMethod = $state('GET');
	let simPath = $state('/');
	let simIp = $state('192.0.2.10');
	let simCountry = $state('US');
	let simContinent = $state('NA');
	let simHeadersText = $state('User-Agent: Mozilla/5.0');
	let simRunning = $state(false);
	let simResult = $state<SimulateResponse | null>(null);

	function parseKVLines(raw: string): Record<string, string> {
		const out: Record<string, string> = {};
		for (const line of raw.split('\n')) {
			const trimmed = line.trim();
			if (!trimmed) continue;
			const idx = trimmed.includes(':') ? trimmed.indexOf(':') : trimmed.indexOf('=');
			if (idx <= 0) continue;
			const k = trimmed.slice(0, idx).trim();
			const v = trimmed.slice(idx + 1).trim();
			if (k) out[k] = v;
		}
		return out;
	}

	function formatKVLines(map?: Record<string, string>): string {
		if (!map) return '';
		return Object.entries(map)
			.map(([k, v]) => `${k}: ${v}`)
			.join('\n');
	}

	function isDynamicPrefix(val: string): boolean {
		return DYNAMIC_PREFIXES.some((p) => p.prefix === val);
	}

	function splitField(field: string): { mode: string; suffix: string } {
		for (const p of DYNAMIC_PREFIXES) {
			if (field.startsWith(p.prefix)) {
				return { mode: p.prefix, suffix: field.slice(p.prefix.length) };
			}
		}
		return { mode: field || 'path', suffix: '' };
	}

	function emptyAction(type = 'set_header'): EditableAction {
		return {
			type,
			url: '',
			status: type === 'redirect' ? 302 : type === 'block' ? 403 : 200,
			path: '',
			headersText: '',
			headerNamesText: '',
			body: '',
			content_type: 'text/plain',
			target: '',
			input: '',
			output: '',
			secret_key: '',
			algorithm: '',
			claimsText: '',
			configText: '',
			length: 32
		};
	}

	function actionToEditable(a: WireAction): EditableAction {
		return {
			type: a.type,
			url: a.url ?? '',
			status: a.status ?? 0,
			path: a.path ?? '',
			headersText: formatKVLines(a.headers),
			headerNamesText: (a.header_names ?? []).join(', '),
			body: a.body ?? '',
			content_type: a.content_type ?? '',
			target: a.target ?? '',
			input: a.input ?? '',
			output: a.output ?? '',
			secret_key: a.secret_key ?? '',
			algorithm: a.algorithm ?? '',
			claimsText: formatKVLines(a.claims),
			configText: formatKVLines(a.config),
			length: a.length ?? 0
		};
	}

	function editableToAction(a: EditableAction): WireAction {
		const out: WireAction = { type: a.type };
		if (a.url.trim()) out.url = a.url.trim();
		if (a.status > 0) out.status = Number(a.status);
		if (a.path.trim()) out.path = a.path.trim();
		const headers = parseKVLines(a.headersText);
		if (Object.keys(headers).length > 0) out.headers = headers;
		const headerNames = splitLinesOrCommas(a.headerNamesText);
		if (headerNames.length > 0) out.header_names = headerNames;
		if (a.body) out.body = a.body;
		if (a.content_type.trim()) out.content_type = a.content_type.trim();
		if (a.target.trim()) out.target = a.target.trim();
		if (a.input.trim()) out.input = a.input.trim();
		if (a.output.trim()) out.output = a.output.trim();
		if (a.secret_key.trim()) out.secret_key = a.secret_key.trim();
		if (a.algorithm.trim()) out.algorithm = a.algorithm.trim();
		const claims = parseKVLines(a.claimsText);
		if (Object.keys(claims).length > 0) out.claims = claims;
		const config = parseKVLines(a.configText);
		if (Object.keys(config).length > 0) out.config = config;
		if (a.length > 0) out.length = Number(a.length);
		return out;
	}

	async function loadDomains() {
		loading = true;
		try {
			const list = await api.get<DomainConfig[]>('/api/v1/domains');
			domains = list ?? [];
			if (!selectedDomain && domains.length > 0) {
				selectedDomain = domains[0].domain;
			}
			if (selectedDomain) {
				await loadDomainData(selectedDomain);
			}
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load domains');
		} finally {
			loading = false;
		}
	}

	async function loadDomainData(domain: string) {
		if (!domain) return;
		loading = true;
		try {
			const [ruleResp, mapResp] = await Promise.all([
				api.get<WireRule[] | { rules?: WireRule[] }>(`/api/v1/domains/${enc(domain)}/auroras`).catch(
					() => [] as WireRule[]
				),
				api.get<AuroraMap[]>(`/api/v1/domains/${enc(domain)}/aurora-maps`).catch(() => [] as AuroraMap[])
			]);
			const rawRules = Array.isArray(ruleResp) ? ruleResp : (ruleResp?.rules ?? []);
			rules = [...rawRules].sort((a, b) => (a.position ?? 0) - (b.position ?? 0));
			maps = (mapResp ?? []).map((m) => ({ ...m }));
			simResult = null;
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load Aurora data');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadDomains();
	});

	function openCreateRule() {
		editingRule = null;
		ruleError = '';
		ruleId = '';
		ruleName = '';
		rulePosition = rules.length > 0 ? Math.max(...rules.map((r) => r.position ?? 0)) + 10 : 10;
		ruleEnabled = true;
		ruleConditions = [
			{ fieldMode: 'path', fieldSuffix: '', operator: 'starts_with', value: '/', negate: false }
		];
		ruleActions = [emptyAction('set_header')];
		ruleModalOpen = true;
	}

	function openEditRule(r: WireRule) {
		editingRule = r;
		ruleError = '';
		ruleId = r.id;
		ruleName = r.name;
		rulePosition = r.position ?? 0;
		ruleEnabled = Boolean(r.enabled);
		ruleConditions = (r.conditions ?? []).map((c) => {
			const { mode, suffix } = splitField(c.field);
			return {
				fieldMode: mode,
				fieldSuffix: suffix,
				operator: c.operator || 'eq',
				value: c.value ?? '',
				negate: Boolean(c.negate)
			};
		});
		ruleActions = (r.actions ?? []).map(actionToEditable);
		if (ruleActions.length === 0) ruleActions = [emptyAction('set_header')];
		ruleModalOpen = true;
	}

	async function handleSaveRule(e: SubmitEvent) {
		e.preventDefault();
		ruleError = '';
		if (!ruleName.trim()) {
			ruleError = 'Rule name is required.';
			return;
		}

		const conditions: WireCondition[] = ruleConditions.map((c) => ({
			field: isDynamicPrefix(c.fieldMode) ? `${c.fieldMode}${c.fieldSuffix.trim()}` : c.fieldMode,
			operator: c.operator,
			value: c.value,
			negate: c.negate
		}));
		const actions = ruleActions.map(editableToAction);

		savingRule = true;
		try {
			const payload = {
				id: ruleId.trim() || undefined,
				name: ruleName.trim(),
				position: Number(rulePosition) || 0,
				enabled: ruleEnabled,
				conditions,
				actions
			};
			if (editingRule) {
				await api.put(
					`/api/v1/domains/${enc(selectedDomain)}/auroras/${enc(editingRule.id)}`,
					payload
				);
				toastStore.success(`Updated rule "${ruleName}".`);
			} else {
				await api.post(`/api/v1/domains/${enc(selectedDomain)}/auroras`, payload);
				toastStore.success(`Created rule "${ruleName}".`);
			}
			ruleModalOpen = false;
			await loadDomainData(selectedDomain);
		} catch (err) {
			ruleError = err instanceof ApiError ? err.message : 'Failed to save rule';
		} finally {
			savingRule = false;
		}
	}

	async function handleDeleteRule(r: WireRule) {
		const ok = await confirmStore.ask({
			title: `Delete Aurora rule "${r.name}"?`,
			message: `Remove rule "${r.name}" from ${selectedDomain}?`,
			confirmLabel: 'Delete rule',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/domains/${enc(selectedDomain)}/auroras/${enc(r.id)}`);
			toastStore.success(`Deleted rule "${r.name}".`);
			await loadDomainData(selectedDomain);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete rule');
		}
	}

	// Aurora Maps CRUD
	function openCreateMap() {
		editingMap = null;
		mapError = '';
		mapName = '';
		mapPairs = [{ key: '', value: '' }];
		mapModalOpen = true;
	}

	function openEditMap(m: MapRow) {
		editingMap = m;
		mapError = '';
		mapName = m.name;
		const pairs = Object.entries(m.entries ?? {}).map(([key, value]) => ({ key, value }));
		mapPairs = pairs.length > 0 ? pairs : [{ key: '', value: '' }];
		mapModalOpen = true;
	}

	async function handleSaveMap(e: SubmitEvent) {
		e.preventDefault();
		mapError = '';
		const name = mapName.trim();
		if (!name) {
			mapError = 'Map name is required.';
			return;
		}
		const entries: Record<string, string> = {};
		for (const p of mapPairs) {
			if (p.key.trim()) entries[p.key.trim()] = p.value;
		}

		savingMap = true;
		try {
			if (editingMap) {
				await api.put(`/api/v1/domains/${enc(selectedDomain)}/aurora-maps/${enc(editingMap.name)}`, {
					name: editingMap.name,
					entries
				});
				toastStore.success(`Updated Aurora map "${editingMap.name}".`);
			} else {
				await api.post(`/api/v1/domains/${enc(selectedDomain)}/aurora-maps`, {
					name,
					entries
				});
				toastStore.success(`Created Aurora map "${name}".`);
			}
			mapModalOpen = false;
			await loadDomainData(selectedDomain);
		} catch (err) {
			mapError = err instanceof ApiError ? err.message : 'Failed to save Aurora map';
		} finally {
			savingMap = false;
		}
	}

	async function handleDeleteMap(m: MapRow) {
		const ok = await confirmStore.ask({
			title: `Delete Aurora map "${m.name}"?`,
			message: `Rules referencing map.${m.name} or map_lookup "${m.name}" will no longer match entries.`,
			confirmLabel: 'Delete map',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/domains/${enc(selectedDomain)}/aurora-maps/${enc(m.name)}`);
			toastStore.success(`Deleted Aurora map "${m.name}".`);
			await loadDomainData(selectedDomain);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete map');
		}
	}

	async function runSimulation(e: SubmitEvent) {
		e.preventDefault();
		if (!selectedDomain) return;
		simRunning = true;
		try {
			simResult = await api.post<SimulateResponse>(
				`/api/v1/domains/${enc(selectedDomain)}/auroras/simulate`,
				{
					method: simMethod,
					path: simPath.trim() || '/',
					headers: parseKVLines(simHeadersText),
					ip: simIp.trim() || undefined,
					country: simCountry.trim().toUpperCase() || undefined,
					continent: simContinent.trim().toUpperCase() || undefined
				}
			);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Simulation failed');
		} finally {
			simRunning = false;
		}
	}

	function actionNeeds(type: string, field: string): boolean {
		const map: Record<string, string[]> = {
			redirect: ['url', 'status'],
			rewrite: ['path'],
			route: ['target'],
			block: ['status', 'body'],
			respond: ['status', 'content_type', 'body', 'headers'],
			set_header: ['headers'],
			set_request_header: ['headers'],
			remove_header: ['header_names'],
			set_cookie: ['input', 'output', 'config'],
			sign_jwt: ['secret_key', 'algorithm', 'claims', 'output'],
			compute_hmac: ['input', 'secret_key', 'algorithm', 'output'],
			hash: ['input', 'algorithm', 'output'],
			decode_json: ['input', 'output'],
			encrypt_aes: ['input', 'secret_key', 'output'],
			decrypt_aes: ['input', 'secret_key', 'output'],
			random_bytes: ['length', 'algorithm', 'output'],
			nanoid: ['length', 'output'],
			timestamp: ['algorithm', 'output']
		};
		if (type in map) return map[type].includes(field);
		// Encoding & ID actions (base64/32/36/62/hex/url encode/decode, uuid, ulid, snowflake, ksuid)
		if (type.endsWith('_encode') || type.endsWith('_decode')) {
			return field === 'input' || field === 'output' || field === 'config';
		}
		return field === 'output';
	}

	const ruleColumns: ColumnDef<WireRule>[] = [
		{ key: 'position', label: 'Pos', sortable: true },
		{ key: 'name', label: 'Rule', sortable: true },
		{ key: 'enabled', label: 'State', sortable: true, sortValue: (r) => (r.enabled ? 1 : 0) },
		{ key: 'conditions', label: 'Conditions', hideOnMobile: true },
		{ key: 'actions', label: 'Actions' },
		{ key: 'ops', label: 'Manage', align: 'right' }
	];

	const mapColumns: ColumnDef<MapRow>[] = [
		{ key: 'name', label: 'Map Name', sortable: true },
		{
			key: 'entries',
			label: 'Entries',
			sortable: true,
			sortValue: (r) => Object.keys(r.entries ?? {}).length
		},
		{ key: 'preview', label: 'Sample Keys', hideOnMobile: true },
		{ key: 'ops', label: 'Actions', align: 'right' }
	];
</script>

<svelte:head>
	<title>Aurora Rules &amp; Maps · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold tracking-tight">Aurora Rules &amp; Maps</h1>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Programmable edge request/response rules, Raft-replicated lookup maps, and live rule simulator.
			</p>
		</div>

		<div class="flex flex-wrap items-center gap-2">
			<label class="sr-only" for="aurora-domain-select">Select domain</label>
			<select
				id="aurora-domain-select"
				class="select !w-56 font-mono text-xs"
				bind:value={selectedDomain}
				onchange={() => loadDomainData(selectedDomain)}
			>
				{#if domains.length === 0}
					<option value="">No domains configured</option>
				{:else}
					{#each domains as d (d.domain)}
						<option value={d.domain}>{d.domain}</option>
					{/each}
				{/if}
			</select>

			{#if activeTab === 'rules' && selectedDomain}
				<button type="button" class="btn btn-primary" onclick={openCreateRule}>
					<Plus class="h-4 w-4" />
					New Rule
				</button>
			{:else if activeTab === 'maps' && selectedDomain}
				<button type="button" class="btn btn-primary" onclick={openCreateMap}>
					<Plus class="h-4 w-4" />
					New Aurora Map
				</button>
			{/if}
		</div>
	</div>

	<!-- Tabs -->
	<div class="flex flex-wrap gap-1 border-b" style="border-color: var(--border);" role="tablist">
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'rules'}
			class="inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium transition-colors"
			style={activeTab === 'rules'
				? 'border-color: var(--accent); color: var(--accent-text);'
				: 'border-color: transparent; color: var(--text-muted);'}
			onclick={() => (activeTab = 'rules')}
		>
			<Layers class="h-4 w-4" />
			Rules ({rules.length})
		</button>
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'maps'}
			class="inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium transition-colors"
			style={activeTab === 'maps'
				? 'border-color: var(--accent); color: var(--accent-text);'
				: 'border-color: transparent; color: var(--text-muted);'}
			onclick={() => (activeTab = 'maps')}
		>
			<Table2 class="h-4 w-4" />
			Aurora Maps ({maps.length})
		</button>
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'simulator'}
			class="inline-flex items-center gap-2 border-b-2 px-4 py-2.5 text-sm font-medium transition-colors"
			style={activeTab === 'simulator'
				? 'border-color: var(--accent); color: var(--accent-text);'
				: 'border-color: transparent; color: var(--text-muted);'}
			onclick={() => (activeTab = 'simulator')}
		>
			<Play class="h-4 w-4" />
			Simulator
		</button>
	</div>

	{#if activeTab === 'rules'}
		<DataTable
			rows={rules}
			columns={ruleColumns}
			rowKey={(r) => r.id || r.name}
			defaultSort="position"
			searchPlaceholder="Search rules by name, field, operator, or action…"
			searchText={(r) => JSON.stringify(r)}
			{loading}
			emptyTitle="No Aurora rules for {selectedDomain || 'this domain'}"
			emptyDescription="Create an Aurora rule to rewrite, route, transform headers, verify JWTs, or perform O(1) map lookups at the edge."
		>
			{#snippet rowSnippet(row)}
				<td class="px-4 py-3 font-mono text-xs" style="color: var(--text-muted);">
					#{row.position}
				</td>
				<td class="px-4 py-3">
					<div class="font-medium">{row.name}</div>
					<div class="font-mono text-xs" style="color: var(--text-muted);">{row.id}</div>
				</td>
				<td class="px-4 py-3">
					<Badge variant={row.enabled ? 'success' : 'neutral'} dot>
						{row.enabled ? 'Enabled' : 'Disabled'}
					</Badge>
				</td>
				<td class="hidden max-w-xs px-4 py-3 md:table-cell">
					<div class="flex flex-wrap gap-1">
						{#each row.conditions ?? [] as c, idx (idx)}
							<Badge variant="neutral" mono>
								{c.negate ? '!' : ''}{c.field} {c.operator} {c.value}
							</Badge>
						{/each}
					</div>
				</td>
				<td class="px-4 py-3">
					<div class="flex flex-wrap gap-1">
						{#each row.actions ?? [] as a, idx (idx)}
							<Badge variant="primary" mono>{a.type}</Badge>
						{/each}
					</div>
				</td>
				<td class="px-4 py-3 text-right">
					<div class="inline-flex items-center gap-1">
						<button type="button" class="btn btn-sm btn-ghost" onclick={() => openEditRule(row)}>
							<Pencil class="h-3.5 w-3.5" />
							Edit
						</button>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							aria-label="Delete rule {row.name}"
							onclick={() => handleDeleteRule(row)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</div>
				</td>
			{/snippet}
		</DataTable>
	{:else if activeTab === 'maps'}
		<DataTable
			rows={maps}
			columns={mapColumns}
			rowKey={(r) => r.name}
			defaultSort="name"
			searchPlaceholder="Search Aurora maps by name or entry key…"
			searchText={(r) => [r.name, ...Object.keys(r.entries ?? {}), ...Object.values(r.entries ?? {})].join(' ')}
			{loading}
			emptyTitle="No Aurora maps for {selectedDomain || 'this domain'}"
			emptyDescription="Create an O(1) lookup map referenced by map.* conditions or the map_lookup operator."
		>
			{#snippet rowSnippet(row)}
				{@const keys = Object.keys(row.entries ?? {})}
				<td class="px-4 py-3 font-mono text-sm font-semibold">{row.name}</td>
				<td class="px-4 py-3">
					<Badge variant="primary" mono>{keys.length} entries</Badge>
				</td>
				<td class="hidden px-4 py-3 font-mono text-xs md:table-cell" style="color: var(--text-muted);">
					{keys.slice(0, 4).join(', ')}{keys.length > 4 ? ` (+${keys.length - 4})` : ''}
				</td>
				<td class="px-4 py-3 text-right">
					<div class="inline-flex items-center gap-1">
						<button type="button" class="btn btn-sm btn-ghost" onclick={() => openEditMap(row)}>
							<Pencil class="h-3.5 w-3.5" />
							Edit Entries
						</button>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							aria-label="Delete map {row.name}"
							onclick={() => handleDeleteMap(row)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</div>
				</td>
			{/snippet}
		</DataTable>
	{:else}
		<div class="grid grid-cols-1 gap-6 lg:grid-cols-2">
			<div class="card">
				<div class="card-header">
					<h2 class="flex items-center gap-2 text-sm font-semibold">
						<Sparkles class="h-4 w-4" />
						Synthetic Request
					</h2>
				</div>
				<form class="card-body space-y-4" onsubmit={runSimulation}>
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
						<div>
							<label class="label" for="sim-method">Method</label>
							<select id="sim-method" class="select font-mono" bind:value={simMethod}>
								<option>GET</option>
								<option>POST</option>
								<option>PUT</option>
								<option>PATCH</option>
								<option>DELETE</option>
								<option>HEAD</option>
								<option>OPTIONS</option>
							</select>
						</div>
						<div class="sm:col-span-2">
							<label class="label" for="sim-path">Path &amp; Query</label>
							<input
								id="sim-path"
								class="input font-mono"
								placeholder="/api/v1/items?page=1"
								required
								bind:value={simPath}
							/>
						</div>
					</div>

					<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
						<div>
							<label class="label" for="sim-ip">Client IP</label>
							<input id="sim-ip" class="input font-mono text-xs" bind:value={simIp} />
						</div>
						<div>
							<label class="label" for="sim-country">Country (ISO-2)</label>
							<input id="sim-country" class="input font-mono text-xs uppercase" bind:value={simCountry} />
						</div>
						<div>
							<label class="label" for="sim-continent">Continent</label>
							<input id="sim-continent" class="input font-mono text-xs uppercase" bind:value={simContinent} />
						</div>
					</div>

					<div>
						<label class="label" for="sim-headers">Request Headers (Key: Value per line)</label>
						<textarea
							id="sim-headers"
							rows="4"
							class="textarea font-mono text-xs"
							bind:value={simHeadersText}
						></textarea>
					</div>

					<button
						type="submit"
						class="btn btn-primary"
						disabled={simRunning || !selectedDomain}
					>
						<Play class="h-4 w-4" />
						{simRunning ? 'Evaluating…' : 'Run Simulation'}
					</button>
				</form>
			</div>

			<div class="card">
				<div class="card-header">
					<h2 class="text-sm font-semibold">Evaluation Result</h2>
				</div>
				<div class="card-body">
					{#if !simResult}
						<p class="text-sm" style="color: var(--text-muted);">
							Submit a synthetic request to test how Aurora rules and maps evaluate for
							<code class="font-mono">{selectedDomain || 'your domain'}</code>.
						</p>
					{:else}
						<div class="space-y-4">
							<div class="flex flex-wrap items-center justify-between gap-2">
								{#if simResult.matched}
									<Badge variant="success">
										<CheckCircle2 class="h-3.5 w-3.5" />
										Matched: {simResult.rule_name || simResult.rule_id}
									</Badge>
								{:else}
									<Badge variant="neutral">
										<XCircle class="h-3.5 w-3.5" />
										No Rule Matched
									</Badge>
								{/if}
								<span class="font-mono text-xs" style="color: var(--text-muted);">
									{simResult.evaluated_rules} rules · {simResult.evaluation_time_us} µs
								</span>
							</div>

							{#if simResult.action}
								<div>
									<div class="label">Terminal Action</div>
									<pre
										class="overflow-x-auto rounded-lg border p-3 font-mono text-xs"
										style="background: var(--bg-inset); border-color: var(--border);"
									>{JSON.stringify(simResult.action_params ?? { type: simResult.action }, null, 2)}</pre>
								</div>
							{/if}

							{#if simResult.non_terminal_actions?.length}
								<div>
									<div class="label">
										Non-Terminal Actions ({simResult.non_terminal_actions.length})
									</div>
									<pre
										class="overflow-x-auto rounded-lg border p-3 font-mono text-xs"
										style="background: var(--bg-inset); border-color: var(--border);"
									>{JSON.stringify(simResult.non_terminal_actions, null, 2)}</pre>
								</div>
							{/if}
						</div>
					{/if}
				</div>
			</div>
		</div>
	{/if}
</div>

<!-- Rule Editor Modal -->
<Modal
	open={ruleModalOpen}
	title={editingRule ? `Edit Aurora Rule` : 'Create Aurora Rule'}
	subtitle="Supports all 12 built-in fields, 10 dynamic field prefixes, 16 operators, and 34 actions."
	size="xl"
	onClose={() => (ruleModalOpen = false)}
>
	<form id="aurora-rule-form" class="space-y-5" onsubmit={handleSaveRule}>
		{#if ruleError}
			<div
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{ruleError}
			</div>
		{/if}

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-12">
			<div class="sm:col-span-5">
				<label class="label" for="ar-name">Rule Name</label>
				<input id="ar-name" class="input" placeholder="Route API traffic" required bind:value={ruleName} />
			</div>
			<div class="sm:col-span-3">
				<label class="label" for="ar-id">Rule ID (optional)</label>
				<input
					id="ar-id"
					class="input font-mono text-xs"
					placeholder="auto-generated"
					disabled={Boolean(editingRule)}
					bind:value={ruleId}
				/>
			</div>
			<div class="sm:col-span-2">
				<label class="label" for="ar-pos">Position</label>
				<input id="ar-pos" type="number" class="input font-mono" bind:value={rulePosition} />
			</div>
			<div class="flex items-end pb-2 sm:col-span-2">
				<label class="inline-flex cursor-pointer items-center gap-2 text-sm font-medium">
					<input id="ar-enabled" type="checkbox" bind:checked={ruleEnabled} />
					Enabled
				</label>
			</div>
		</div>

		<!-- Conditions -->
		<div class="space-y-2.5">
			<div class="flex items-center justify-between">
				<h3 class="text-sm font-semibold">Conditions (all must match)</h3>
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() =>
						(ruleConditions = [
							...ruleConditions,
							{ fieldMode: 'path', fieldSuffix: '', operator: 'eq', value: '', negate: false }
						])}
				>
					<Plus class="h-3.5 w-3.5" />
					Add Condition
				</button>
			</div>

			{#each ruleConditions as cond, i (i)}
				{@const dyn = DYNAMIC_PREFIXES.find((p) => p.prefix === cond.fieldMode)}
				<div
					class="grid grid-cols-1 items-end gap-2.5 rounded-lg border p-3 md:grid-cols-12"
					style="border-color: var(--border); background: var(--bg-raised);"
				>
					<div class="md:col-span-3">
						<label class="label" for="cond-field-{i}">Field</label>
						<select id="cond-field-{i}" class="select font-mono text-xs" bind:value={cond.fieldMode}>
							<optgroup label="Request & Context Fields">
								{#each STATIC_FIELDS as f (f)}
									<option value={f}>{f}</option>
								{/each}
							</optgroup>
							<optgroup label="Dynamic Prefixes (10)">
								{#each DYNAMIC_PREFIXES as p (p.prefix)}
									<option value={p.prefix}>{p.label}</option>
								{/each}
							</optgroup>
						</select>
					</div>

					{#if dyn}
						<div class="md:col-span-2">
							<label class="label" for="cond-suffix-{i}">Key / Path</label>
							<input
								id="cond-suffix-{i}"
								class="input font-mono text-xs"
								placeholder={dyn.placeholder}
								bind:value={cond.fieldSuffix}
							/>
						</div>
					{/if}

					<div class={dyn ? 'md:col-span-2' : 'md:col-span-3'}>
						<label class="label" for="cond-op-{i}">Operator</label>
						<select id="cond-op-{i}" class="select font-mono text-xs" bind:value={cond.operator}>
							{#each OPERATORS as op (op)}
								<option value={op}>{op}</option>
							{/each}
						</select>
					</div>

					<div class={dyn ? 'md:col-span-3' : 'md:col-span-4'}>
						<label class="label" for="cond-val-{i}">Value</label>
						<input
							id="cond-val-{i}"
							class="input font-mono text-xs"
							placeholder={cond.operator === 'map_lookup'
								? 'map_name'
								: cond.operator === 'cidr'
									? '192.0.2.0/24'
									: 'value'}
							disabled={cond.operator === 'exists' || cond.operator === 'not_exists'}
							bind:value={cond.value}
						/>
					</div>

					<div class="flex items-center justify-between gap-2 pb-1 md:col-span-2">
						<label class="inline-flex cursor-pointer items-center gap-1.5 text-xs font-medium">
							<input type="checkbox" bind:checked={cond.negate} />
							NOT
						</label>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost !px-1.5"
							aria-label="Remove condition {i + 1}"
							onclick={() => (ruleConditions = ruleConditions.filter((_, idx) => idx !== i))}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</div>
				</div>
			{/each}
		</div>

		<!-- Actions -->
		<div class="space-y-2.5">
			<div class="flex items-center justify-between">
				<h3 class="text-sm font-semibold">Actions (executed in order)</h3>
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => (ruleActions = [...ruleActions, emptyAction('set_header')])}
				>
					<Plus class="h-3.5 w-3.5" />
					Add Action
				</button>
			</div>

			{#each ruleActions as act, i (i)}
				<div
					class="space-y-3 rounded-lg border p-3"
					style="border-color: var(--border); background: var(--bg-raised);"
				>
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div class="flex items-center gap-2">
							<label class="label !mb-0" for="act-type-{i}">Action #{i + 1}</label>
							<select
								id="act-type-{i}"
								class="select !w-56 font-mono text-xs"
								bind:value={act.type}
							>
								{#each ACTION_GROUPS as grp (grp.group)}
									<optgroup label={grp.group}>
										{#each grp.actions as a (a)}
											<option value={a}>{a}</option>
										{/each}
									</optgroup>
								{/each}
							</select>
						</div>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							disabled={ruleActions.length <= 1}
							aria-label="Remove action {i + 1}"
							onclick={() => (ruleActions = ruleActions.filter((_, idx) => idx !== i))}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</div>

					<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
						{#if actionNeeds(act.type, 'url')}
							<div>
								<label class="label" for="act-url-{i}">Redirect URL</label>
								<input id="act-url-{i}" class="input font-mono text-xs" placeholder="https://example.com/new" bind:value={act.url} />
							</div>
						{/if}
						{#if actionNeeds(act.type, 'status')}
							<div>
								<label class="label" for="act-status-{i}">HTTP Status</label>
								<input id="act-status-{i}" type="number" class="input font-mono text-xs" bind:value={act.status} />
							</div>
						{/if}
						{#if actionNeeds(act.type, 'path')}
							<div>
								<label class="label" for="act-path-{i}">Rewrite Path</label>
								<input id="act-path-{i}" class="input font-mono text-xs" placeholder="/v2/api" bind:value={act.path} />
							</div>
						{/if}
						{#if actionNeeds(act.type, 'target')}
							<div class="sm:col-span-2">
								<label class="label" for="act-target-{i}">Route Target URI</label>
								<input
									id="act-target-{i}"
									class="input font-mono text-xs"
									placeholder="origin://backend | flare://worker | nebula:///index.html | redirect://302/https://example.com"
									bind:value={act.target}
								/>
							</div>
						{/if}
						{#if actionNeeds(act.type, 'content_type')}
							<div>
								<label class="label" for="act-ct-{i}">Content-Type</label>
								<input id="act-ct-{i}" class="input font-mono text-xs" placeholder="application/json" bind:value={act.content_type} />
							</div>
						{/if}
						{#if actionNeeds(act.type, 'body')}
							<div class="sm:col-span-2">
								<label class="label" for="act-body-{i}">Response Body</label>
								<textarea id="act-body-{i}" rows="2" class="textarea font-mono text-xs" bind:value={act.body}></textarea>
							</div>
						{/if}
						{#if actionNeeds(act.type, 'headers')}
							<div class="sm:col-span-2">
								<label class="label" for="act-headers-{i}">Headers (Key: Value per line)</label>
								<textarea
									id="act-headers-{i}"
									rows="2"
									class="textarea font-mono text-xs"
									placeholder="X-Custom: value"
									bind:value={act.headersText}
								></textarea>
							</div>
						{/if}
						{#if actionNeeds(act.type, 'header_names')}
							<div class="sm:col-span-2">
								<label class="label" for="act-hnames-{i}">Header Names (comma-separated)</label>
								<input id="act-hnames-{i}" class="input font-mono text-xs" placeholder="X-Powered-By, Server" bind:value={act.headerNamesText} />
							</div>
						{/if}
						{#if actionNeeds(act.type, 'input')}
							<div>
								<label class="label" for="act-input-{i}">Input (value or {'{{field}}'})</label>
								<input id="act-input-{i}" class="input font-mono text-xs" placeholder={'{{header.Authorization}}'} bind:value={act.input} />
							</div>
						{/if}
						{#if actionNeeds(act.type, 'output')}
							<div>
								<label class="label" for="act-output-{i}">Output ctx Key / Cookie Name</label>
								<input id="act-output-{i}" class="input font-mono text-xs" placeholder="result_var" bind:value={act.output} />
							</div>
						{/if}
						{#if actionNeeds(act.type, 'secret_key')}
							<div>
								<label class="label" for="act-secret-{i}">Domain Secret Key Name</label>
								<input id="act-secret-{i}" class="input font-mono text-xs" placeholder="jwt_signing_key" bind:value={act.secret_key} />
							</div>
						{/if}
						{#if actionNeeds(act.type, 'algorithm')}
							<div>
								<label class="label" for="act-algo-{i}">Algorithm / Format</label>
								<input id="act-algo-{i}" class="input font-mono text-xs" placeholder="sha256 / HS256 / unix" bind:value={act.algorithm} />
							</div>
						{/if}
						{#if actionNeeds(act.type, 'length')}
							<div>
								<label class="label" for="act-len-{i}">Length / Byte Count</label>
								<input id="act-len-{i}" type="number" min="1" class="input font-mono text-xs" bind:value={act.length} />
							</div>
						{/if}
						{#if actionNeeds(act.type, 'claims')}
							<div class="sm:col-span-2">
								<label class="label" for="act-claims-{i}">JWT Claims (Key: Value per line)</label>
								<textarea id="act-claims-{i}" rows="2" class="textarea font-mono text-xs" placeholder="sub: user-123&#10;iss: edge" bind:value={act.claimsText}></textarea>
							</div>
						{/if}
						{#if actionNeeds(act.type, 'config')}
							<div class="sm:col-span-2">
								<label class="label" for="act-cfg-{i}">Config Options (Key: Value per line)</label>
								<textarea id="act-cfg-{i}" rows="2" class="textarea font-mono text-xs" placeholder="http_only: true&#10;same_site: Lax" bind:value={act.configText}></textarea>
							</div>
						{/if}
					</div>
				</div>
			{/each}
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (ruleModalOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="aurora-rule-form" class="btn btn-primary" disabled={savingRule}>
			{savingRule ? 'Saving…' : editingRule ? 'Update Rule' : 'Create Rule'}
		</button>
	{/snippet}
</Modal>

<!-- Aurora Map Modal -->
<Modal
	open={mapModalOpen}
	title={editingMap ? `Edit Aurora Map "${editingMap.name}"` : 'Create Aurora Map'}
	subtitle="O(1) Raft-replicated lookup table for {selectedDomain}."
	size="lg"
	onClose={() => (mapModalOpen = false)}
>
	<form id="aurora-map-form" class="space-y-4" onsubmit={handleSaveMap}>
		{#if mapError}
			<div
				class="rounded-lg border px-3 py-2 text-sm"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{mapError}
			</div>
		{/if}

		<div>
			<label class="label" for="am-name">Map Name</label>
			<input
				id="am-name"
				class="input font-mono"
				placeholder="redirects_map"
				disabled={Boolean(editingMap)}
				required
				bind:value={mapName}
			/>
			<p class="field-hint">Allowed characters: letters, digits, <code>.</code>, <code>_</code>, <code>-</code>.</p>
		</div>

		<div class="space-y-2">
			<div class="flex items-center justify-between">
				<span class="label !mb-0">Key → Value Entries</span>
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => (mapPairs = [...mapPairs, { key: '', value: '' }])}
				>
					<Plus class="h-3.5 w-3.5" />
					Add Entry
				</button>
			</div>

			{#each mapPairs as pair, i (i)}
				<div class="grid grid-cols-12 items-center gap-2">
					<div class="col-span-5">
						<label class="sr-only" for="am-k-{i}">Key {i + 1}</label>
						<input
							id="am-k-{i}"
							class="input font-mono text-xs"
							placeholder="key"
							bind:value={pair.key}
						/>
					</div>
					<div class="col-span-6">
						<label class="sr-only" for="am-v-{i}">Value {i + 1}</label>
						<input
							id="am-v-{i}"
							class="input font-mono text-xs"
							placeholder="value"
							bind:value={pair.value}
						/>
					</div>
					<div class="col-span-1 text-right">
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost !px-1.5"
							aria-label="Remove map entry {i + 1}"
							onclick={() => (mapPairs = mapPairs.filter((_, idx) => idx !== i))}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</div>
				</div>
			{/each}
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (mapModalOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="aurora-map-form" class="btn btn-primary" disabled={savingMap}>
			{savingMap ? 'Saving…' : editingMap ? 'Save Map' : 'Create Map'}
		</button>
	{/snippet}
</Modal>
