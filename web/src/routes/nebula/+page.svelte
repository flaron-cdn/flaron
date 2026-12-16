<script lang="ts">
	import { onMount } from 'svelte';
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
		KeyRound
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, formatDateTime, joinLines, splitLinesOrCommas } from '$lib/format';
	import { Badge, DirtyGuard, StatCard } from '$lib/components';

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

	// Detail data for selected site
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

	// Upload tarball state
	let tarFile = $state<File | null>(null);
	let versionTag = $state('');
	let uploading = $state(false);
	let busy = $state(false);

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
		cfgInitialSnapshot = JSON.stringify(buildConfigPayload());
	}

	async function loadSites() {
		loading = true;
		try {
			const list = await api.get<NebulaSiteItem[]>('/api/v1/nebula/sites');
			sites = list ?? [];
			if (!selectedSiteId && sites.length > 0) {
				selectedSiteId = sites[0].site_id;
			}
			if (selectedSiteId) {
				await loadSiteDetails(selectedSiteId);
			}
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load Nebula sites');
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
			toastStore.success(`Nebula config updated for ${selectedSiteId}.`);
			await loadSiteDetails(selectedSiteId);
			const list = await api.get<NebulaSiteItem[]>('/api/v1/nebula/sites').catch(() => sites);
			sites = list;
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update Nebula config');
		} finally {
			savingCfg = false;
		}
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
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to broadcast purge');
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
			toastStore.success(`Disabled Nebula serving for ${selectedSiteId}.`);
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
				'This disables Nebula serving, clears the active manifest, and marks deployed blobs deprecated so GC can reclaim them.',
			confirmLabel: 'Delete deployment',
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
			title: `Trigger retention GC for "${selectedSiteId}"?`,
			message: 'Marks all deprecated retention blobs as expired so edge nodes can reclaim disk space.',
			confirmLabel: 'Run GC'
		});
		if (!ok) return;

		busy = true;
		try {
			const res = await api.post<{ status: string; expired_count: number }>(
				`/api/v1/sites/${enc(selectedSiteId)}/nebula/retention/gc`
			);
			toastStore.success(
				res.expired_count > 0
					? `Retention GC marked ${res.expired_count} blob(s) expired.`
					: 'Retention GC complete — no deprecated blobs to expire.'
			);
			await loadSiteDetails(selectedSiteId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'GC failed');
		} finally {
			busy = false;
		}
	}
</script>

<svelte:head>
	<title>Nebula Static Sites · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<h1 class="text-2xl font-bold tracking-tight">Nebula Static Sites</h1>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Content-addressed static site hosting with tarball deployments, custom error pages, retention GC, and hit stats.
			</p>
		</div>

		<div class="flex flex-wrap items-center gap-2">
			<label class="sr-only" for="nebula-site-select">Select Site</label>
			<select
				id="nebula-site-select"
				class="select !w-56 font-mono text-xs"
				bind:value={selectedSiteId}
				onchange={() => loadSiteDetails(selectedSiteId)}
			>
				{#if sites.length === 0}
					<option value="">No domains available</option>
				{:else}
					{#each sites as s (s.site_id)}
						<option value={s.site_id}>
							{s.site_id} {s.enabled ? '(ON)' : '(OFF)'}
						</option>
					{/each}
				{/if}
			</select>

			<a href="/nebula/keys" class="btn btn-secondary">
				<KeyRound class="h-4 w-4" />
				Deploy Keys
			</a>
		</div>
	</div>

	{#if siteStatus}
		<div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
			<StatCard
				label="Serving State"
				value={siteStatus.enabled ? 'Enabled' : 'Disabled'}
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
				label="Active Blobs"
				value={formatBytes(retention?.total_active_bytes ?? siteStatus.retention?.active_bytes ?? 0)}
				tone="primary"
			/>
			<StatCard
				label="Deprecated Blobs"
				value={formatBytes(
					retention?.total_deprecated_bytes ?? siteStatus.retention?.deprecated_bytes ?? 0
				)}
				tone={(retention?.total_deprecated_bytes ?? 0) > 0 ? 'warning' : 'default'}
			/>
		</div>
	{/if}

	<!-- Tabs -->
	<div class="flex flex-wrap gap-1 border-b" style="border-color: var(--border);" role="tablist">
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'config'}
			class="border-b-2 px-4 py-2.5 text-sm font-medium"
			style={activeTab === 'config'
				? 'border-color: var(--accent); color: var(--accent-text);'
				: 'border-color: transparent; color: var(--text-muted);'}
			onclick={() => (activeTab = 'config')}
		>
			Configuration
		</button>
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'deploy'}
			class="border-b-2 px-4 py-2.5 text-sm font-medium"
			style={activeTab === 'deploy'
				? 'border-color: var(--accent); color: var(--accent-text);'
				: 'border-color: transparent; color: var(--text-muted);'}
			onclick={() => (activeTab = 'deploy')}
		>
			Deploy &amp; Manifest
		</button>
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'retention'}
			class="border-b-2 px-4 py-2.5 text-sm font-medium"
			style={activeTab === 'retention'
				? 'border-color: var(--accent); color: var(--accent-text);'
				: 'border-color: transparent; color: var(--text-muted);'}
			onclick={() => (activeTab = 'retention')}
		>
			Retention &amp; GC ({retention?.entries.length ?? 0})
		</button>
		<button
			type="button"
			role="tab"
			aria-selected={activeTab === 'hits'}
			class="border-b-2 px-4 py-2.5 text-sm font-medium"
			style={activeTab === 'hits'
				? 'border-color: var(--accent); color: var(--accent-text);'
				: 'border-color: transparent; color: var(--text-muted);'}
			onclick={() => (activeTab = 'hits')}
		>
			Hit Stats ({hits.length})
		</button>
	</div>

	{#if loading}
		<div class="card p-6">
			<div class="h-44 animate-pulse rounded" style="background: var(--bg-raised);"></div>
		</div>
	{:else if !selectedSiteId}
		<div class="card p-8 text-center">
			<p class="text-sm" style="color: var(--text-muted);">
				Create a Proxy Domain first to configure Nebula static site hosting.
			</p>
		</div>
	{:else if activeTab === 'config'}
		<div class="card">
			<div class="card-header">
				<h2 class="text-sm font-semibold">Nebula Configuration for {selectedSiteId}</h2>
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
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<label class="flex cursor-pointer items-start gap-3 rounded-lg border p-3" style="border-color: var(--border); background: var(--bg-raised);">
						<input type="checkbox" class="mt-0.5" bind:checked={cfgEnabled} />
						<span>
							<span class="block text-sm font-medium">Enable Nebula Static Serving</span>
							<span class="block text-xs" style="color: var(--text-muted);">
								Serve deployed static assets directly from edge disk storage.
							</span>
						</span>
					</label>

					<label class="flex cursor-pointer items-start gap-3 rounded-lg border p-3" style="border-color: var(--border); background: var(--bg-raised);">
						<input type="checkbox" class="mt-0.5" bind:checked={cfgOverlayMode} />
						<span>
							<span class="block text-sm font-medium">Overlay Mode</span>
							<span class="block text-xs" style="color: var(--text-muted);">
								Fall through to upstream origin when a requested path is not in the static manifest.
							</span>
						</span>
					</label>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="neb-spa">SPA Fallback Path</label>
						<input
							id="neb-spa"
							class="input font-mono text-xs"
							placeholder="/index.html"
							bind:value={cfgSpaFallback}
						/>
						<p class="field-hint">Served for unmatched client-side routes (e.g. React/SvelteKit SPAs).</p>
					</div>

					<div>
						<label class="label" for="neb-bypass">Bypass Path Prefixes (one per line)</label>
						<textarea
							id="neb-bypass"
							rows="3"
							class="textarea font-mono text-xs"
							placeholder="/api/&#10;/webhooks/"
							bind:value={cfgBypassText}
						></textarea>
						<p class="field-hint">Requests under these prefixes bypass Nebula and proxy to origin.</p>
					</div>
				</div>

				<div class="space-y-2.5">
					<div class="flex items-center justify-between">
						<div>
							<h3 class="text-sm font-semibold">Custom Error Pages</h3>
							<p class="text-xs" style="color: var(--text-muted);">
								Map any HTTP 4xx/5xx status code (e.g. 404, 403, 500) to a static file path in your bundle.
							</p>
						</div>
						<button
							type="button"
							class="btn btn-sm btn-secondary"
							onclick={() => (cfgErrorPages = [...cfgErrorPages, { code: '404', path: '/404.html' }])}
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
		</div>

		<DirtyGuard
			dirty={cfgDirty}
			saving={savingCfg}
			onSave={handleSaveConfig}
			onReset={() => siteStatus && applyStatusToForm(siteStatus)}
		/>
	{:else if activeTab === 'deploy'}
		<div class="grid grid-cols-1 gap-6 lg:grid-cols-3">
			<div class="card">
				<div class="card-header">
					<h2 class="flex items-center gap-2 text-sm font-semibold">
						<Upload class="h-4 w-4" />
						Deploy Tarball (.tar)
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

					<div>
						<label class="label" for="neb-tarball">Uncompressed TAR Archive (application/x-tar)</label>
						<input
							id="neb-tarball"
							type="file"
							accept=".tar,application/x-tar"
							class="input text-xs"
							onchange={(e) => {
								const files = (e.currentTarget as HTMLInputElement).files;
								tarFile = files && files[0] ? files[0] : null;
							}}
						/>
						<p class="field-hint">
							Create with <code>tar -cf site.tar -C dist .</code> (max 256 MiB).
						</p>
					</div>

					<button
						type="submit"
						class="btn btn-primary w-full"
						disabled={uploading || !tarFile}
					>
						<Upload class="h-4 w-4" />
						{uploading ? 'Uploading & Replicating…' : 'Upload & Deploy Site'}
					</button>
				</form>
			</div>

			<div class="card lg:col-span-2">
				<div class="card-header">
					<div>
						<h2 class="flex items-center gap-2 text-sm font-semibold">
							<FileCode2 class="h-4 w-4" />
							Active Deployment
						</h2>
					</div>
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
							Disable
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
							<code>.tar</code> bundle to deploy.
						</p>
					{:else}
						<div class="grid grid-cols-2 gap-3 rounded-lg border p-3 text-xs sm:grid-cols-4" style="border-color: var(--border); background: var(--bg-raised);">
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
								<div style="color: var(--text-muted);">Uploaded From Edge</div>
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
							<div class="max-h-80 overflow-y-auto rounded-lg border" style="border-color: var(--border);">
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
										{#each deploymentDetail.files as f (f.request_path)}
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
						Retention Entries ({retention?.entries.length ?? 0})
					</h2>
					<p class="text-xs" style="color: var(--text-muted);">
						Active: {formatBytes(retention?.total_active_bytes ?? 0)} · Deprecated:
						{formatBytes(retention?.total_deprecated_bytes ?? 0)}
					</p>
				</div>
				<button type="button" class="btn btn-sm btn-primary" disabled={busy} onclick={handleRunGC}>
					<Recycle class="h-3.5 w-3.5" />
					Trigger Manual GC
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
							{#each retention.entries as entry (entry.content_hash)}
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
					Static Asset Hit Counters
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
						Plasma counter store is not enabled on this node.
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
							{#each hits as h (h.path)}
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
