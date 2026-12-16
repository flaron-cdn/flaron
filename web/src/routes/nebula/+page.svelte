<script lang="ts">
	import { onMount } from 'svelte';
	import { page } from '$app/state';
	import {
		FolderArchive,
		Upload,
		Save,
		Trash2,
		RefreshCw,
		Recycle,
		BarChart3,
		FileCode2,
		PowerOff,
		Plus,
		Terminal,
		Copy,
		Check
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, formatDateTime, joinLines, splitLinesOrCommas } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		DirtyGuard,
		FilterableSelect,
		PageHeader,
		SectionTabs,
		StatCard,
		ToggleSwitch
	} from '$lib/components';
	import type { SectionTabItem, SelectOption } from '$lib/components';

	const NEBULA_SECTION_TABS: SectionTabItem[] = [
		{ id: 'sites', label: 'Sites & Deployments', href: '/nebula' },
		{ id: 'keys', label: 'Deploy Keys', href: '/nebula/keys' }
	];

	interface DeploymentSummary {
		manifest_hash: string;
		file_count: number;
		total_bytes: number;
		deployed_by?: string;
		deployed_at?: string;
		version_tag?: string;
		uploaded_from_edge?: string;
	}

	interface NebulaSiteItem {
		site_id: string;
		enabled: boolean;
		overlay_mode?: boolean;
		spa_fallback_path?: string;
		bypass_path_prefixes?: string[];
		current_manifest?: string;
		deployment?: DeploymentSummary;
		retention?: { active_bytes: number; deprecated_bytes: number };
		error_pages?: Record<string, string>;
	}

	interface DeploymentFileItem {
		request_path: string;
		content_hash: string;
		size: number;
		content_type?: string;
		content_encoding?: string;
		etag?: string;
	}

	interface DeploymentDetail {
		manifest_hash: string;
		site_id: string;
		file_count: number;
		total_bytes: number;
		deployed_by?: string;
		deployed_at?: string;
		uploaded_from_edge?: string;
		version_tag?: string;
		files: DeploymentFileItem[];
	}

	interface RetentionEntry {
		content_hash: string;
		size: number;
		state: string;
		first_seen_at?: string;
		deprecated_at?: string;
	}

	interface RetentionResponse {
		site_id: string;
		total_active_bytes: number;
		total_deprecated_bytes: number;
		entries: RetentionEntry[];
	}

	interface HitEntry {
		path: string;
		count: number;
	}

	let sites = $state<NebulaSiteItem[]>([]);
	let selectedSiteId = $state('');
	let activeTab = $state<'config' | 'deploy' | 'retention' | 'hits'>('config');
	let loading = $state(true);

	// Detail data
	let siteStatus = $state<NebulaSiteItem | null>(null);
	let deploymentDetail = $state<DeploymentDetail | null>(null);
	let retention = $state<RetentionResponse | null>(null);
	let hits = $state<HitEntry[]>([]);
	let hitsUnavailable = $state(false);

	// Config editor state
	let cfgEnabled = $state(false);
	let cfgOverlayMode = $state(false);
	let cfgSpaFallback = $state('');
	let cfgBypassText = $state('');
	let cfgErrorPages = $state<{ code: string; path: string }[]>([]);
	let cfgInitialSnapshot = $state('');
	let savingCfg = $state(false);
	let advancedCfgOpen = $state(false);

	// Upload tarball state
	let tarFile = $state<File | null>(null);
	let versionTag = $state('');
	let uploading = $state(false);
	let dragging = $state(false);
	let cliOpen = $state(false);
	let copiedCli = $state(false);
	let busy = $state(false);

	let siteOptions = $derived<SelectOption[]>(
		sites.map((s) => ({
			value: s.site_id,
			label: s.site_id,
			badge: s.enabled ? 'Live' : 'Off',
			description: s.deployment
				? `${s.deployment.file_count} files · ${formatBytes(s.deployment.total_bytes)}`
				: 'No deployment yet'
		}))
	);

	let advancedSummary = $derived.by(() => {
		const bCount = splitLinesOrCommas(cfgBypassText).length;
		const eCount = cfgErrorPages.filter((e) => e.code.trim() && e.path.trim()).length;
		const parts: string[] = [];
		if (bCount) parts.push(`${bCount} bypass prefix(es)`);
		if (eCount) parts.push(`${eCount} error page(s)`);
		return parts.length > 0 ? parts.join(' · ') : 'None';
	});

	let cliSnippet = $derived(
		`tar -cf site.tar -C dist .\ncurl -X POST \\\n  -H "Authorization: Bearer <YOUR_DEPLOY_KEY>" \\\n  -H "Content-Type: application/x-tar" \\\n  -H "X-Nebula-Version-Tag: v1.0.0" \\\n  --data-binary @site.tar \\\n  "https://<admin-host>/api/v1/sites/${selectedSiteId || 'site.example.com'}/nebula/deploy"`
	);

	function buildConfigPayload() {
		const error_pages: Record<number, string> = {};
		for (const row of cfgErrorPages) {
			const code = parseInt(row.code.trim(), 10);
			if (Number.isFinite(code) && code >= 400 && code <= 599 && row.path.trim()) {
				error_pages[code] = row.path.trim();
			}
		}
		return {
			enabled: cfgEnabled,
			overlay_mode: cfgOverlayMode,
			spa_fallback_path: cfgSpaFallback.trim(),
			bypass_path_prefixes: splitLinesOrCommas(cfgBypassText),
			error_pages
		};
	}

	let cfgDirty = $derived(
		cfgInitialSnapshot !== '' && JSON.stringify(buildConfigPayload()) !== cfgInitialSnapshot
	);

	function applyStatusToForm(st: NebulaSiteItem) {
		siteStatus = st;
		cfgEnabled = Boolean(st.enabled);
		cfgOverlayMode = Boolean(st.overlay_mode);
		cfgSpaFallback = st.spa_fallback_path ?? '';
		cfgBypassText = joinLines(st.bypass_path_prefixes);
		cfgErrorPages = Object.entries(st.error_pages ?? {}).map(([code, path]) => ({
			code,
			path
		}));
		advancedCfgOpen =
			(st.bypass_path_prefixes?.length ?? 0) > 0 || Object.keys(st.error_pages ?? {}).length > 0;
		cfgInitialSnapshot = JSON.stringify(buildConfigPayload());
	}

	async function loadSites() {
		loading = true;
		try {
			const list = await api.get<NebulaSiteItem[]>('/api/v1/nebula/sites');
			sites = list ?? [];
			const urlSite = page.url.searchParams.get('site') || page.url.searchParams.get('domain');
			if (urlSite && sites.some((s) => s.site_id === urlSite)) {
				selectedSiteId = urlSite;
			} else if (!selectedSiteId && sites.length > 0) {
				selectedSiteId = sites[0].site_id;
			}
			if (selectedSiteId) {
				await loadSiteDetails(selectedSiteId);
			}
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load static sites');
		} finally {
			loading = false;
		}
	}

	async function loadSiteDetails(siteId: string) {
		if (!siteId) return;
		loading = true;
		hitsUnavailable = false;
		deploymentDetail = null;
		try {
			const [st, ret] = await Promise.all([
				api.get<NebulaSiteItem>(`/api/v1/sites/${enc(siteId)}/nebula/status`),
				api
					.get<RetentionResponse>(`/api/v1/sites/${enc(siteId)}/nebula/retention`)
					.catch(() => ({
						site_id: siteId,
						total_active_bytes: 0,
						total_deprecated_bytes: 0,
						entries: []
					}))
			]);
			applyStatusToForm({ ...st, site_id: st.site_id || siteId });
			retention = ret;

			const manifest = st.current_manifest || st.deployment?.manifest_hash;
			if (manifest) {
				deploymentDetail = await api
					.get<DeploymentDetail>(
						`/api/v1/sites/${enc(siteId)}/nebula/deployments/${enc(manifest)}`
					)
					.catch(() => null);
			}

			try {
				const h = await api.get<{ hits: HitEntry[] }>(`/api/v1/sites/${enc(siteId)}/nebula/hits`);
				hits = h?.hits ?? [];
			} catch (err) {
				if (err instanceof ApiError && err.status === 503) {
					hitsUnavailable = true;
				}
				hits = [];
			}
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load site details');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadSites();
	});

	async function handleSaveConfig() {
		if (!selectedSiteId) return;
		savingCfg = true;
		try {
			await api.put(`/api/v1/sites/${enc(selectedSiteId)}/nebula/config`, buildConfigPayload());
			toastStore.success(`Static hosting settings updated for ${selectedSiteId}.`);
			await loadSiteDetails(selectedSiteId);
			const list = await api.get<NebulaSiteItem[]>('/api/v1/nebula/sites').catch(() => sites);
			sites = list;
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update settings');
		} finally {
			savingCfg = false;
		}
	}

	function handleDrop(e: DragEvent) {
		e.preventDefault();
		dragging = false;
		const f = e.dataTransfer?.files?.[0];
		if (f) tarFile = f;
	}

	async function handleUploadTarball(e: SubmitEvent) {
		e.preventDefault();
		if (!selectedSiteId || !tarFile) {
			toastStore.error('Select a .tar archive to deploy.');
			return;
		}
		uploading = true;
		try {
			const headers: Record<string, string> = {
				'Content-Type': 'application/x-tar'
			};
			if (versionTag.trim()) {
				headers['X-Nebula-Version-Tag'] = versionTag.trim();
			}
			const res = await api.upload<{
				manifest_hash: string;
				file_count: number;
				total_bytes: number;
				deduplicated_bytes: number;
			}>(`/api/v1/sites/${enc(selectedSiteId)}/nebula/deploy`, tarFile, 'POST', headers);
			toastStore.success(
				`Deployed ${res.file_count} files (${formatBytes(res.total_bytes)}, deduped ${formatBytes(res.deduplicated_bytes)}).`
			);
			tarFile = null;
			versionTag = '';
			await loadSiteDetails(selectedSiteId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Tarball deploy failed');
		} finally {
			uploading = false;
		}
	}

	async function handlePurgePromote() {
		if (!selectedSiteId) return;
		busy = true;
		try {
			await api.post(`/api/v1/sites/${enc(selectedSiteId)}/nebula/purge`);
			toastStore.success(`Re-broadcasted deployment manifest for ${selectedSiteId}.`);
			await loadSiteDetails(selectedSiteId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to broadcast manifest');
		} finally {
			busy = false;
		}
	}

	async function handleDisableSite() {
		if (!selectedSiteId) return;
		busy = true;
		try {
			await api.put(`/api/v1/sites/${enc(selectedSiteId)}/nebula/config`, {
				...buildConfigPayload(),
				enabled: false
			});
			toastStore.success(`Disabled static hosting for ${selectedSiteId}.`);
			await loadSiteDetails(selectedSiteId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to disable site');
		} finally {
			busy = false;
		}
	}

	async function handleDeleteDeployment() {
		if (!selectedSiteId) return;
		const ok = await confirmStore.ask({
			title: `Delete active deployment for "${selectedSiteId}"?`,
			message:
				'This turns off static serving, clears the active manifest, and marks old files deprecated so garbage collection can reclaim disk space.',
			confirmLabel: 'Delete Deployment',
			danger: true
		});
		if (!ok) return;

		busy = true;
		try {
			await api.del(`/api/v1/sites/${enc(selectedSiteId)}/nebula/deployment`);
			toastStore.success(`Cleared deployment for ${selectedSiteId}.`);
			await loadSiteDetails(selectedSiteId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to clear deployment');
		} finally {
			busy = false;
		}
	}

	async function handleRunGC() {
		if (!selectedSiteId) return;
		const ok = await confirmStore.ask({
			title: `Run storage cleanup (GC) for "${selectedSiteId}"?`,
			message: 'Marks deprecated static files as expired so edge nodes can free disk space.',
			confirmLabel: 'Run Cleanup'
		});
		if (!ok) return;

		busy = true;
		try {
			const res = await api.post<{ status: string; expired_count: number }>(
				`/api/v1/sites/${enc(selectedSiteId)}/nebula/retention/gc`
			);
			toastStore.success(
				res.expired_count > 0
					? `Storage GC marked ${res.expired_count} deprecated blob(s) expired.`
					: 'Storage GC complete — no deprecated blobs to reclaim.'
			);
			await loadSiteDetails(selectedSiteId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'GC failed');
		} finally {
			busy = false;
		}
	}

	async function copyCli() {
		await navigator.clipboard.writeText(cliSnippet);
		copiedCli = true;
		setTimeout(() => (copiedCli = false), 1500);
	}
</script>

<svelte:head>
	<title>Static Hosting (Nebula) · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Static Hosting (Nebula)"
		subtitle="Host static websites and single-page apps directly from edge storage with zero origin server."
	>
		{#snippet actions()}
			<div class="w-60">
				<FilterableSelect
					id="nebula-site-select"
					ariaLabel="Select static site"
					size="sm"
					mono
					placeholder="Select a site…"
					options={siteOptions}
					bind:value={selectedSiteId}
					onchange={(v) => loadSiteDetails(v)}
				/>
			</div>
		{/snippet}
	</PageHeader>

	<SectionTabs tabs={NEBULA_SECTION_TABS} activeId="sites" ariaLabel="Static Hosting sections" />

	{#if siteStatus}
		<div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
			<StatCard
				label="Serving State"
				value={siteStatus.enabled ? 'Live' : 'Off'}
				tone={siteStatus.enabled ? 'success' : 'default'}
			>
				{#snippet icon()}<FolderArchive class="h-4 w-4" />{/snippet}
			</StatCard>
			<StatCard
				label="Deployed Files"
				value={siteStatus.deployment?.file_count ?? 0}
				sub={formatBytes(siteStatus.deployment?.total_bytes ?? 0)}
			/>
			<StatCard
				label="Active Storage"
				value={formatBytes(retention?.total_active_bytes ?? siteStatus.retention?.active_bytes ?? 0)}
			/>
			<StatCard
				label="Reclaimable"
				value={formatBytes(
					retention?.total_deprecated_bytes ?? siteStatus.retention?.deprecated_bytes ?? 0
				)}
				tone={(retention?.total_deprecated_bytes ?? 0) > 0 ? 'warning' : 'default'}
			/>
		</div>
	{/if}

	<!-- Sub-tabs -->
	<div
		class="inline-flex flex-wrap rounded-lg border p-1"
		style="border-color: var(--border); background: var(--bg-raised);"
		role="tablist"
	>
		{#each [
			{ id: 'config', label: 'Configuration' },
			{ id: 'deploy', label: 'Deploy & Files' },
			{ id: 'retention', label: `Storage & GC (${retention?.entries.length ?? 0})` },
			{ id: 'hits', label: `Top Hits (${hits.length})` }
		] as t (t.id)}
			<button
				type="button"
				role="tab"
				aria-selected={activeTab === t.id}
				class="rounded-md px-3 py-1.5 text-xs font-medium transition-colors"
				style={activeTab === t.id
					? 'background: var(--bg-surface); color: var(--text-primary); box-shadow: var(--shadow-sm);'
					: 'color: var(--text-muted);'}
				onclick={() => (activeTab = t.id as typeof activeTab)}
			>
				{t.label}
			</button>
		{/each}
	</div>

	{#if loading}
		<div class="card p-6">
			<div class="h-44 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else if !selectedSiteId}
		<div class="card p-8 text-center">
			<p class="text-sm font-medium">No sites available for static hosting yet.</p>
			<p class="mt-1 text-xs" style="color: var(--text-muted);">
				Add a domain in Sites &amp; Domains (choose Static Site mode) to start deploying bundles.
			</p>
			<a href="/domains" class="btn btn-primary mt-4">Add a Site</a>
		</div>
	{:else if activeTab === 'config'}
		<div class="space-y-4">
			<div class="card">
				<div class="card-header">
					<h2 class="text-sm font-semibold">Static Serving for {selectedSiteId}</h2>
					<button
						type="button"
						class="btn btn-sm btn-primary"
						disabled={savingCfg || !cfgDirty}
						onclick={handleSaveConfig}
					>
						<Save class="h-3.5 w-3.5" />
						{savingCfg ? 'Saving…' : 'Save Configuration'}
					</button>
				</div>
				<div class="card-body space-y-5">
					<ToggleSwitch
						id="neb-enabled"
						label="Enable Static Hosting (Nebula)"
						description="Serve uploaded static files directly from every edge node's content-addressed disk store."
						bind:checked={cfgEnabled}
					/>

					<div>
						<span class="label">Serving Mode</span>
						<div class="grid grid-cols-1 gap-3 sm:grid-cols-2" role="radiogroup" aria-label="Serving mode">
							<label
								class="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3"
								style={!cfgOverlayMode
									? 'border-color: var(--accent); background: var(--accent-muted);'
									: 'border-color: var(--border); background: var(--bg-raised);'}
							>
								<input
									type="radio"
									name="nebula-mode"
									class="mt-0.5"
									checked={!cfgOverlayMode}
									onchange={() => (cfgOverlayMode = false)}
								/>
								<span>
									<span class="block text-sm font-semibold">Standalone Static Site</span>
									<span class="mt-0.5 block text-xs" style="color: var(--text-muted);">
										All requests are served from your uploaded static bundle (returns 404 or SPA fallback if missing).
									</span>
								</span>
							</label>
							<label
								class="flex cursor-pointer items-start gap-2.5 rounded-lg border p-3"
								style={cfgOverlayMode
									? 'border-color: var(--accent); background: var(--accent-muted);'
									: 'border-color: var(--border); background: var(--bg-raised);'}
							>
								<input
									type="radio"
									name="nebula-mode"
									class="mt-0.5"
									checked={cfgOverlayMode}
									onchange={() => (cfgOverlayMode = true)}
								/>
								<span>
									<span class="block text-sm font-semibold">Overlay on Backend Origin</span>
									<span class="mt-0.5 block text-xs" style="color: var(--text-muted);">
										Serve matching static files from edge storage and forward missing paths to the site's origin.
									</span>
								</span>
							</label>
						</div>
					</div>

					<div class="max-w-lg">
						<div class="mb-1 flex items-center justify-between">
							<label class="label !mb-0" for="neb-spa">SPA Fallback Path (optional)</label>
							<button
								type="button"
								class="btn btn-sm btn-ghost !py-0.5 text-xs"
								onclick={() => (cfgSpaFallback = '/index.html')}
							>
								Use /index.html
							</button>
						</div>
						<input
							id="neb-spa"
							class="input font-mono text-xs"
							placeholder="/index.html"
							bind:value={cfgSpaFallback}
						/>
						<p class="field-hint">
							Served when visitors navigate to client-side routes in React, Vue, or SvelteKit apps.
						</p>
					</div>
				</div>
			</div>

			<CollapsibleSection
				title="Bypass Prefixes & Custom Error Pages"
				subtitle="Forward specific URL prefixes to origin or map HTTP 4xx/5xx errors to custom static HTML files."
				summary={advancedSummary}
				bind:open={advancedCfgOpen}
			>
				<div class="space-y-5">
					<div>
						<label class="label" for="neb-bypass">Bypass Path Prefixes (one per line)</label>
						<textarea
							id="neb-bypass"
							rows="3"
							class="textarea font-mono text-xs"
							placeholder="/api/&#10;/webhooks/"
							bind:value={cfgBypassText}
						></textarea>
						<p class="field-hint">
							Requests matching these prefixes skip static hosting and proxy directly to origin.
						</p>
					</div>

					<div class="space-y-2.5">
						<div class="flex items-center justify-between">
							<div>
								<h3 class="text-sm font-semibold">Custom Error Pages</h3>
								<p class="text-xs" style="color: var(--text-muted);">
									Map any HTTP 400–599 status code to a file inside your static bundle.
								</p>
							</div>
							<button
								type="button"
								class="btn btn-sm btn-secondary"
								onclick={() =>
									(cfgErrorPages = [...cfgErrorPages, { code: '404', path: '/404.html' }])}
							>
								<Plus class="h-3.5 w-3.5" />
								Add Status Page
							</button>
						</div>

						{#if cfgErrorPages.length === 0}
							<p class="text-xs" style="color: var(--text-muted);">No custom error pages mapped.</p>
						{:else}
							{#each cfgErrorPages as ep, i (i)}
								<div class="grid grid-cols-12 items-center gap-2">
									<div class="col-span-3">
										<label class="sr-only" for="ep-code-{i}">Status Code</label>
										<input
											id="ep-code-{i}"
											type="number"
											min="400"
											max="599"
											class="input font-mono text-xs"
											placeholder="404"
											bind:value={ep.code}
										/>
									</div>
									<div class="col-span-8">
										<label class="sr-only" for="ep-path-{i}">File Path</label>
										<input
											id="ep-path-{i}"
											class="input font-mono text-xs"
											placeholder="/404.html"
											bind:value={ep.path}
										/>
									</div>
									<div class="col-span-1 text-right">
										<button
											type="button"
											class="btn btn-sm btn-danger-ghost !px-1.5"
											aria-label="Remove error page {i + 1}"
											onclick={() => (cfgErrorPages = cfgErrorPages.filter((_, idx) => idx !== i))}
										>
											<Trash2 class="h-3.5 w-3.5" />
										</button>
									</div>
								</div>
							{/each}
						{/if}
					</div>
				</div>
			</CollapsibleSection>
		</div>

		<DirtyGuard
			dirty={cfgDirty}
			saving={savingCfg}
			onSave={handleSaveConfig}
			onReset={() => siteStatus && applyStatusToForm(siteStatus)}
		/>
	{:else if activeTab === 'deploy'}
		<div class="grid grid-cols-1 gap-6 lg:grid-cols-3">
			<div class="space-y-4">
				<div class="card">
					<div class="card-header">
						<h2 class="flex items-center gap-2 text-sm font-semibold">
							<Upload class="h-4 w-4" />
							Upload Static Bundle (.tar)
						</h2>
					</div>
					<form class="card-body space-y-4" onsubmit={handleUploadTarball}>
						<div>
							<label class="label" for="neb-version-tag">Version Tag (optional)</label>
							<input
								id="neb-version-tag"
								class="input font-mono text-xs"
								placeholder="v1.4.2 or git-sha"
								bind:value={versionTag}
							/>
						</div>

						<!-- Drag-and-drop tar zone -->
						<div
							role="region"
							aria-label="Tarball drop zone"
							class="rounded-lg border-2 border-dashed p-4 text-center transition-colors"
							style={dragging
								? 'border-color: var(--accent); background: var(--accent-muted);'
								: 'border-color: var(--border-strong); background: var(--bg-raised);'}
							ondragover={(e) => {
								e.preventDefault();
								dragging = true;
							}}
							ondragleave={() => (dragging = false)}
							ondrop={handleDrop}
						>
							<Upload class="mx-auto h-6 w-6" style="color: var(--text-muted);" />
							<p class="mt-2 text-xs font-medium">
								{tarFile
									? `${tarFile.name} (${formatBytes(tarFile.size)})`
									: 'Drop an uncompressed .tar bundle here'}
							</p>
							<label class="btn btn-sm btn-secondary mt-3 cursor-pointer">
								Choose .tar File
								<input
									id="neb-tarball"
									type="file"
									accept=".tar,application/x-tar"
									class="sr-only"
									onchange={(e) => {
										const files = (e.currentTarget as HTMLInputElement).files;
										tarFile = files && files[0] ? files[0] : null;
									}}
								/>
							</label>
							<p class="mt-2 text-[11px]" style="color: var(--text-muted);">
								Build with <code>tar -cf site.tar -C dist .</code> (max 256 MiB)
							</p>
						</div>

						<button
							type="submit"
							class="btn btn-primary w-full"
							disabled={uploading || !tarFile}
						>
							<Upload class="h-4 w-4" />
							{uploading ? 'Uploading & Replicating…' : 'Upload & Deploy'}
						</button>
					</form>
				</div>

				<CollapsibleSection
					title="Deploy from CLI / CI"
					subtitle="Automate deployments with a scoped deploy key."
					bind:open={cliOpen}
				>
					<div class="space-y-3">
						<div class="flex items-center justify-between">
							<a href="/nebula/keys" class="text-xs font-medium hover:underline" style="color: var(--accent-text);">
								Manage Deploy Keys →
							</a>
							<button type="button" class="btn btn-sm btn-secondary" onclick={copyCli}>
								{#if copiedCli}<Check class="h-3.5 w-3.5" />{:else}<Copy class="h-3.5 w-3.5" />{/if}
								{copiedCli ? 'Copied' : 'Copy'}
							</button>
						</div>
						<pre
							class="overflow-x-auto rounded-lg border p-2.5 font-mono text-[11px]"
							style="background: var(--bg-inset); border-color: var(--border);"
						>{cliSnippet}</pre>
					</div>
				</CollapsibleSection>
			</div>

			<div class="card lg:col-span-2">
				<div class="card-header">
					<h2 class="flex items-center gap-2 text-sm font-semibold">
						<FileCode2 class="h-4 w-4" />
						Active Deployment
					</h2>
					<div class="flex flex-wrap items-center gap-1.5">
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							disabled={busy || !siteStatus?.deployment}
							onclick={handlePurgePromote}
						>
							<RefreshCw class="h-3.5 w-3.5" />
							Re-broadcast
						</button>
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							disabled={busy || !siteStatus?.enabled}
							onclick={handleDisableSite}
						>
							<PowerOff class="h-3.5 w-3.5" />
							Pause
						</button>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost"
							disabled={busy || !siteStatus?.deployment}
							onclick={handleDeleteDeployment}
						>
							<Trash2 class="h-3.5 w-3.5" />
							Delete Deployment
						</button>
					</div>
				</div>
				<div class="card-body space-y-4">
					{#if !siteStatus?.deployment && !deploymentDetail}
						<p class="text-sm" style="color: var(--text-muted);">
							No active deployment for <code class="font-mono">{selectedSiteId}</code>. Upload a
							<code>.tar</code> bundle on the left or deploy from CI.
						</p>
					{:else}
						<div
							class="grid grid-cols-2 gap-3 rounded-lg border p-3 text-xs sm:grid-cols-4"
							style="border-color: var(--border); background: var(--bg-raised);"
						>
							<div>
								<div style="color: var(--text-muted);">Manifest Hash</div>
								<div class="mt-0.5 font-mono font-semibold">
									{(deploymentDetail?.manifest_hash || siteStatus?.deployment?.manifest_hash || '').slice(0, 16)}…
								</div>
							</div>
							<div>
								<div style="color: var(--text-muted);">Version Tag</div>
								<div class="mt-0.5 font-mono">
									{deploymentDetail?.version_tag || siteStatus?.deployment?.version_tag || '—'}
								</div>
							</div>
							<div>
								<div style="color: var(--text-muted);">Uploaded From</div>
								<div class="mt-0.5 font-mono">
									{deploymentDetail?.uploaded_from_edge || siteStatus?.deployment?.uploaded_from_edge || '—'}
								</div>
							</div>
							<div>
								<div style="color: var(--text-muted);">Deployed At</div>
								<div class="mt-0.5">
									{formatDateTime(deploymentDetail?.deployed_at || siteStatus?.deployment?.deployed_at)}
								</div>
							</div>
						</div>

						{#if deploymentDetail?.files?.length}
							<div class="max-h-96 overflow-y-auto rounded-lg border" style="border-color: var(--border);">
								<table class="w-full border-collapse text-left text-xs">
									<thead>
										<tr
											class="border-b uppercase tracking-wider"
											style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
										>
											<th class="px-3 py-2">Path</th>
											<th class="px-3 py-2">Type</th>
											<th class="px-3 py-2">Encoding</th>
											<th class="px-3 py-2 text-right">Size</th>
										</tr>
									</thead>
									<tbody class="divide-y" style="border-color: var(--border);">
										{#each deploymentDetail.files as f, idx (`${f.request_path}-${idx}`)}
											<tr>
												<td class="px-3 py-2 font-mono">{f.request_path}</td>
												<td class="px-3 py-2" style="color: var(--text-muted);">{f.content_type || '—'}</td>
												<td class="px-3 py-2 font-mono">{f.content_encoding || 'identity'}</td>
												<td class="px-3 py-2 text-right font-mono">{formatBytes(f.size)}</td>
											</tr>
										{/each}
									</tbody>
								</table>
							</div>
						{/if}
					{/if}
				</div>
			</div>
		</div>
	{:else if activeTab === 'retention'}
		<div class="card">
			<div class="card-header">
				<div>
					<h2 class="flex items-center gap-2 text-sm font-semibold">
						<Recycle class="h-4 w-4" />
						Stored File Blobs ({retention?.entries.length ?? 0})
					</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						Active: {formatBytes(retention?.total_active_bytes ?? 0)} · Deprecated:
						{formatBytes(retention?.total_deprecated_bytes ?? 0)}
					</p>
				</div>
				<button type="button" class="btn btn-sm btn-primary" disabled={busy} onclick={handleRunGC}>
					<Recycle class="h-3.5 w-3.5" />
					Run Cleanup (GC)
				</button>
			</div>
			<div class="overflow-x-auto">
				{#if !retention?.entries?.length}
					<div class="p-6 text-center text-sm" style="color: var(--text-muted);">
						No retention entries tracked for this site.
					</div>
				{:else}
					<table class="w-full border-collapse text-left text-xs">
						<thead>
							<tr
								class="border-b uppercase tracking-wider"
								style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
							>
								<th class="px-4 py-2">Content Hash</th>
								<th class="px-4 py-2">State</th>
								<th class="px-4 py-2 text-right">Size</th>
								<th class="px-4 py-2">First Seen</th>
								<th class="px-4 py-2">Deprecated At</th>
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each retention.entries as entry, idx (`${entry.content_hash}-${idx}`)}
								<tr>
									<td class="px-4 py-2.5 font-mono">{entry.content_hash.slice(0, 24)}…</td>
									<td class="px-4 py-2.5">
										<Badge
											variant={entry.state === 'ACTIVE'
												? 'success'
												: entry.state === 'DEPRECATED'
													? 'warning'
													: 'danger'}
										>
											{entry.state}
										</Badge>
									</td>
									<td class="px-4 py-2.5 text-right font-mono">{formatBytes(entry.size)}</td>
									<td class="px-4 py-2.5" style="color: var(--text-muted);">
										{formatDateTime(entry.first_seen_at)}
									</td>
									<td class="px-4 py-2.5" style="color: var(--text-muted);">
										{formatDateTime(entry.deprecated_at)}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				{/if}
			</div>
		</div>
	{:else}
		<div class="card">
			<div class="card-header">
				<h2 class="flex items-center gap-2 text-sm font-semibold">
					<BarChart3 class="h-4 w-4" />
					Top Static Asset Hits
				</h2>
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					onclick={() => loadSiteDetails(selectedSiteId)}
				>
					<RefreshCw class="h-3.5 w-3.5" />
					Refresh
				</button>
			</div>
			<div class="overflow-x-auto">
				{#if hitsUnavailable}
					<div class="p-6 text-center text-sm" style="color: var(--text-muted);">
						Global synced counter store (Plasma) is not enabled on this node.
					</div>
				{:else if hits.length === 0}
					<div class="p-6 text-center text-sm" style="color: var(--text-muted);">
						No static asset hits recorded yet for {selectedSiteId}.
					</div>
				{:else}
					<table class="w-full border-collapse text-left text-xs">
						<thead>
							<tr
								class="border-b uppercase tracking-wider"
								style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
							>
								<th class="px-4 py-2">Asset Path</th>
								<th class="px-4 py-2 text-right">Hits</th>
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each hits as h, idx (`${h.path}-${idx}`)}
								<tr>
									<td class="px-4 py-2.5 font-mono">{h.path}</td>
									<td class="px-4 py-2.5 text-right font-mono font-semibold">
										{h.count.toLocaleString()}
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				{/if}
			</div>
		</div>
	{/if}
</div>
