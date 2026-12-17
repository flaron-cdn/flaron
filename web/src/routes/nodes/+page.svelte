<script lang="ts">
	import { onMount } from 'svelte';
	import {
		Server,
		Crown,
		ShieldPlus,
		Trash2,
		Copy,
		Check,
		PauseCircle,
		PlayCircle,
		ArrowRightLeft,
		UserMinus,
		ChevronDown,
		ChevronUp,
		Pencil,
		RefreshCw,
		CheckCircle2,
		Clock,
		MapPin
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { sseStore } from '$lib/sse.svelte';
	import { nodeColor } from '$lib/theme.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatDateTime, formatNodeRegion } from '$lib/format';
	import {
		Badge,
		CollapsibleSection,
		FilterableSelect,
		Modal,
		PageHeader,
		StatCard
	} from '$lib/components';
	import type { SelectOption } from '$lib/components';
	import type {
		AllowedPeer,
		AllowedPeersListResponse,
		ClusterStatusResponse,
		EdgeNode
	} from '$lib/types';

	interface MergedNode {
		id: string;
		location?: string;
		public_ip?: string;
		public_ipv6?: string;
		raft_address?: string;
		continent?: string;
		country?: string;
		joined_at?: string;
		raft_role: string;
		draining: boolean;
		healthy: boolean;
	}

	let edges = $state<EdgeNode[]>([]);
	let clusterStatus = $state<ClusterStatusResponse | null>(null);
	let allowlist = $state<AllowedPeersListResponse>({
		allowed_peers: [],
		effective_ips: [],
		leader_raft_address: ''
	});
	let loading = $state(true);
	let busyNode = $state<string | null>(null);
	let transferring = $state(false);

	// Guided 3-step onboarding state
	let onboardOpen = $state(false);
	let newPeerIp = $state('');
	let newPeerLabel = $state('');
	let lastAddedPeer = $state<{ ip: string; label: string } | null>(null);
	let addingPeer = $state(false);
	let peerError = $state('');
	let showEffectiveIps = $state(false);
	let copiedJoin = $state(false);

	// Edit peer label modal
	let editPeer = $state<AllowedPeer | null>(null);
	let editPeerLabel = $state('');
	let savingPeerLabel = $state(false);

	// Edit node region modal
	const CONTINENT_OPTIONS: SelectOption[] = [
		{ value: 'AF', label: 'Africa', badge: 'AF' },
		{ value: 'AN', label: 'Antarctica', badge: 'AN' },
		{ value: 'AS', label: 'Asia', badge: 'AS' },
		{ value: 'EU', label: 'Europe', badge: 'EU' },
		{ value: 'NA', label: 'North America', badge: 'NA' },
		{ value: 'OC', label: 'Oceania', badge: 'OC' },
		{ value: 'SA', label: 'South America', badge: 'SA' }
	];

	let editRegionNode = $state<MergedNode | null>(null);
	let editRegionLocation = $state('');
	let editRegionContinent = $state('');
	let editRegionCountry = $state('');
	let savingRegion = $state(false);
	let regionError = $state('');

	function openEditRegion(node: MergedNode) {
		editRegionNode = node;
		editRegionLocation = node.location ?? '';
		editRegionContinent = (node.continent ?? '').toUpperCase();
		editRegionCountry = (node.country ?? '').toUpperCase();
		regionError = '';
	}

	async function handleSaveRegion(e: SubmitEvent) {
		e.preventDefault();
		if (!editRegionNode) return;
		regionError = '';
		const country = editRegionCountry.trim().toUpperCase();
		if (country && !/^[A-Z]{2}$/.test(country)) {
			regionError = 'Country must be a 2-letter ISO-3166 alpha-2 code (e.g. US, AU, DE) or empty.';
			return;
		}
		savingRegion = true;
		try {
			await api.put(`/api/v1/edges/${enc(editRegionNode.id)}`, {
				location: editRegionLocation.trim(),
				continent: editRegionContinent.trim().toUpperCase(),
				country
			});
			toastStore.success(`Updated region for "${editRegionNode.id}".`);
			editRegionNode = null;
			await loadAll();
		} catch (err) {
			regionError = err instanceof ApiError ? err.message : 'Failed to update node region';
		} finally {
			savingRegion = false;
		}
	}

	async function loadAll() {
		loading = true;
		try {
			const [edgeList, statusResp, peerResp] = await Promise.all([
				api.get<EdgeNode[]>('/api/v1/edges').catch(() => [] as EdgeNode[]),
				api.get<ClusterStatusResponse>('/api/v1/cluster/status').catch(() => null),
				authStore.isAdmin
					? api
							.get<AllowedPeersListResponse>('/api/v1/cluster/allowed-peers')
							.catch(() => ({ allowed_peers: [], effective_ips: [], leader_raft_address: '' }))
					: Promise.resolve({ allowed_peers: [], effective_ips: [], leader_raft_address: '' })
			]);
			edges = edgeList ?? [];
			clusterStatus = statusResp;
			allowlist = peerResp;
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load cluster nodes');
		} finally {
			loading = false;
		}
	}

	onMount(() => {
		loadAll();
	});

	let mergedNodes = $derived.by((): MergedNode[] => {
		const map = new Map<string, MergedNode>();
		for (const e of edges) {
			map.set(e.id, {
				id: e.id,
				location: e.location,
				public_ip: e.public_ip,
				public_ipv6: e.public_ipv6,
				raft_address: e.raft_address,
				continent: e.continent,
				country: e.country,
				joined_at: e.joined_at,
				raft_role: clusterStatus?.leader === e.id ? 'leader' : 'voter',
				draining: Boolean(e.draining),
				healthy: e.healthy ?? true
			});
		}
		for (const n of sseStore.data?.nodes ?? []) {
			const existing = map.get(n.id);
			map.set(n.id, {
				id: n.id,
				location: n.location || existing?.location,
				public_ip: n.public_ip || existing?.public_ip,
				public_ipv6: n.public_ipv6 || existing?.public_ipv6,
				raft_address: n.raft_address || existing?.raft_address,
				continent: n.continent || existing?.continent,
				country: n.country || existing?.country,
				joined_at: n.joined_at || existing?.joined_at,
				raft_role: n.raft_role || existing?.raft_role || 'follower',
				draining: Boolean(n.draining),
				healthy: n.healthy
			});
		}
		return Array.from(map.values()).sort((a, b) => {
			if (a.raft_role === 'leader' && b.raft_role !== 'leader') return -1;
			if (b.raft_role === 'leader' && a.raft_role !== 'leader') return 1;
			return a.id.localeCompare(b.id);
		});
	});

	let healthyCount = $derived(mergedNodes.filter((n) => n.healthy && !n.draining).length);
	let voterCount = $derived(sseStore.data?.voter_count ?? clusterStatus?.voters ?? mergedNodes.length);

	let leaderAddr = $derived(
		allowlist.leader_raft_address || clusterStatus?.leader_addr || '<leader-raft-ip>:4647'
	);

	let snippetNodeId = $derived(
		lastAddedPeer?.label || newPeerLabel.trim() || 'edge-new-1'
	);
	let snippetPublicIp = $derived(
		(lastAddedPeer?.ip || newPeerIp.trim() || '<NODE_PUBLIC_IPV4>').split('/')[0]
	);

	let joinSnippet = $derived(
		`flaron join \\\n  --node-id ${snippetNodeId} \\\n  --join ${leaderAddr} \\\n  --public-ip ${snippetPublicIp}`
	);

	// Step 3 live verification: check if lastAddedPeer appears in live SSE node list
	let joinedPendingNode = $derived.by(() => {
		if (!lastAddedPeer) return null;
		const cleanIp = lastAddedPeer.ip.split('/')[0];
		return (
			mergedNodes.find(
				(n) =>
					(lastAddedPeer?.label && n.id === lastAddedPeer.label) ||
					n.public_ip === cleanIp ||
					n.public_ipv6 === cleanIp
			) ?? null
		);
	});

	async function copyJoinSnippet() {
		await navigator.clipboard.writeText(joinSnippet);
		copiedJoin = true;
		setTimeout(() => (copiedJoin = false), 1500);
	}

	async function handleToggleDrain(node: MergedNode) {
		const next = !node.draining;
		const ok = await confirmStore.ask({
			title: `${next ? 'Drain' : 'Resume'} edge node "${node.id}"?`,
			message: next
				? `Node "${node.id}" will return 503 on health probes so edge traffic drains gracefully.`
				: `Node "${node.id}" will return 200 OK on health probes and resume serving live traffic.`,
			confirmLabel: next ? 'Drain Node' : 'Resume Node',
			danger: next
		});
		if (!ok) return;

		busyNode = node.id;
		try {
			await api.post(`/api/v1/nodes/${enc(node.id)}/drain`, { draining: next });
			toastStore.success(`Node "${node.id}" is now ${next ? 'draining' : 'active'}.`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update drain state');
		} finally {
			busyNode = null;
		}
	}

	async function handleTransferLeadership() {
		const ok = await confirmStore.ask({
			title: 'Transfer Raft Leadership?',
			message:
				'The current Raft leader will step down cleanly and hand off leadership to another healthy voting node.',
			confirmLabel: 'Transfer Leadership',
			danger: true
		});
		if (!ok) return;

		transferring = true;
		try {
			await api.post('/api/v1/cluster/transfer-leadership');
			toastStore.success('Raft leadership transfer initiated.');
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Leadership transfer failed');
		} finally {
			transferring = false;
		}
	}

	async function handleRemoveVoter(node: MergedNode) {
		const remaining = Math.max(0, voterCount - 1);
		const quorumNote =
			remaining <= 1
				? ` Warning: cluster will drop to ${remaining} voter (no fault tolerance).`
				: remaining % 2 === 0
					? ` Note: cluster will drop from ${voterCount} to ${remaining} voters (odd voter counts like 3 or 5 are recommended for quorum fault tolerance).`
					: '';

		const ok = await confirmStore.ask({
			title: `Remove Raft voter "${node.id}"?`,
			message: `Removes "${node.id}" from the Raft voting quorum and emits NODE_LEAVE to clean up its cluster registry entry and peer allowlist.${quorumNote}`,
			confirmLabel: 'Remove Voter',
			danger: true,
			requireText: node.id
		});
		if (!ok) return;

		busyNode = node.id;
		try {
			await api.post(`/api/v1/cluster/remove-voter?id=${enc(node.id)}`);
			toastStore.success(`Removed voter "${node.id}" from cluster.`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Remove voter failed');
		} finally {
			busyNode = null;
		}
	}

	async function handleAddAllowedPeer(e: SubmitEvent) {
		e.preventDefault();
		peerError = '';
		const ip = newPeerIp.trim();
		const label = newPeerLabel.trim();
		if (!ip) {
			peerError = 'IPv4, IPv6, or CIDR range is required.';
			return;
		}
		addingPeer = true;
		try {
			await api.post('/api/v1/cluster/allowed-peers', { ip, label });
			lastAddedPeer = { ip, label };
			toastStore.success(`Authorized peer ${ip} across the cluster.`);
			newPeerIp = '';
			newPeerLabel = '';
			await loadAll();
		} catch (err) {
			peerError = err instanceof ApiError ? err.message : 'Failed to authorize peer';
		} finally {
			addingPeer = false;
		}
	}

	async function handleUpdatePeerLabel(e: SubmitEvent) {
		e.preventDefault();
		if (!editPeer) return;
		savingPeerLabel = true;
		try {
			await api.put('/api/v1/cluster/allowed-peers', {
				ip: editPeer.ip,
				label: editPeerLabel.trim()
			});
			toastStore.success(`Updated label for ${editPeer.ip}.`);
			editPeer = null;
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to update label');
		} finally {
			savingPeerLabel = false;
		}
	}

	async function handleRevokePeer(peer: AllowedPeer) {
		const ok = await confirmStore.ask({
			title: `Revoke authorization for "${peer.ip}"?`,
			message:
				'Cluster ports (:4647/:4648/:4649) will immediately silent-drop traffic from this IP unless it belongs to a registered edge node.',
			confirmLabel: 'Revoke Peer',
			danger: true
		});
		if (!ok) return;

		try {
			await api.del(`/api/v1/cluster/allowed-peers?ip=${enc(peer.ip)}`);
			toastStore.success(`Revoked peer ${peer.ip}.`);
			await loadAll();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to revoke peer');
		}
	}
</script>

<svelte:head>
	<title>Edge Nodes & Peers · Flaron</title>
</svelte:head>

<div class="space-y-6">
	<PageHeader
		title="Edge Nodes & Peers"
		subtitle="Live edge fleet health, graceful node draining, Raft leadership, and cluster peer IP authorization."
	>
		{#snippet badges()}
			<Badge variant={sseStore.connected ? 'success' : 'warning'} dot>
				{sseStore.freshnessLabel}
			</Badge>
		{/snippet}
		{#snippet actions()}
			<button type="button" class="btn btn-secondary" onclick={loadAll}>
				<RefreshCw class="h-4 w-4" />
				Refresh
			</button>
			{#if authStore.isAdmin}
				<button
					type="button"
					class="btn btn-secondary"
					disabled={transferring}
					onclick={handleTransferLeadership}
				>
					<ArrowRightLeft class="h-4 w-4" />
					{transferring ? 'Transferring…' : 'Transfer Leadership'}
				</button>
				<button
					type="button"
					class="btn btn-primary"
					onclick={() => (onboardOpen = !onboardOpen)}
				>
					<ShieldPlus class="h-4 w-4" />
					Add Edge Node
				</button>
			{/if}
		{/snippet}
	</PageHeader>

	<div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
		<StatCard
			label="Fleet Quorum"
			value="{healthyCount} / {mergedNodes.length}"
			sub="{voterCount} Raft voters"
			tone={healthyCount === mergedNodes.length && mergedNodes.length > 0 ? 'success' : 'warning'}
		>
			{#snippet icon()}<Server class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Raft Leader"
			value={sseStore.data?.leader_id || clusterStatus?.leader || '—'}
			sub="Term #{sseStore.data?.raft_term ?? clusterStatus?.term ?? 0}"
			mono
		>
			{#snippet icon()}<Crown class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Cluster Health"
			value={sseStore.data?.health_status || 'Healthy'}
			sub="Raft index {sseStore.data?.raft_index ?? '—'}"
			tone={sseStore.data?.health_status === 'degraded' ? 'danger' : 'success'}
		/>
		<StatCard
			label="Effective Peer IPs"
			value={allowlist.effective_ips.length}
			sub="{allowlist.allowed_peers.length} explicit allowlist rules"
		>
			{#snippet icon()}<ShieldPlus class="h-4 w-4" />{/snippet}
		</StatCard>
	</div>

	<!-- Guided 3-Step Node Onboarding & Allowlist Panel -->
	{#if authStore.isAdmin}
		<CollapsibleSection
			title="Add / Authorize New Edge Node (3-Step Guide)"
			subtitle="Authorize a new server's IP on cluster ports (:4647, :4648, :4649), copy its tailored join command, and watch it connect live."
			summary="{allowlist.allowed_peers.length} authorized · {allowlist.effective_ips.length} effective IPs"
			bind:open={onboardOpen}
		>
			<div class="space-y-5">
				<!-- Step 1 -->
				<div class="space-y-2.5">
					<div class="flex items-center gap-2">
						<span
							class="inline-flex h-5 w-5 items-center justify-center rounded-full text-xs font-bold"
							style="background: var(--accent); color: var(--on-accent);"
						>
							1
						</span>
						<h3 class="text-sm font-semibold">Authorize the New Node's IPv4 / IPv6</h3>
					</div>

					<form class="grid grid-cols-1 items-end gap-3 sm:grid-cols-12" onsubmit={handleAddAllowedPeer}>
						<div class="sm:col-span-5">
							<label class="label" for="peer-ip">Peer IPv4, IPv6, or CIDR</label>
							<input
								id="peer-ip"
								class="input font-mono text-xs"
								placeholder="198.51.100.42 or 2001:db8::42/128"
								required
								bind:value={newPeerIp}
							/>
						</div>
						<div class="sm:col-span-5">
							<label class="label" for="peer-label">Node ID / Label</label>
							<input
								id="peer-label"
								class="input font-mono text-xs"
								placeholder="edge-ap-south-1"
								bind:value={newPeerLabel}
							/>
						</div>
						<div class="sm:col-span-2">
							<button type="submit" class="btn btn-primary w-full" disabled={addingPeer}>
								{addingPeer ? 'Adding…' : 'Authorize IP'}
							</button>
						</div>
					</form>

					{#if peerError}
						<div
							class="rounded-lg border px-3 py-2 text-xs"
							style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
							role="alert"
						>
							{peerError}
						</div>
					{/if}
				</div>

				<!-- Step 2 -->
				<div class="space-y-2.5 border-t pt-4" style="border-color: var(--border);">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div class="flex items-center gap-2">
							<span
								class="inline-flex h-5 w-5 items-center justify-center rounded-full text-xs font-bold"
								style="background: var(--accent); color: var(--on-accent);"
							>
								2
							</span>
							<h3 class="text-sm font-semibold">Run the Join Command on the New Server</h3>
						</div>
						<button type="button" class="btn btn-sm btn-secondary" onclick={copyJoinSnippet}>
							{#if copiedJoin}<Check class="h-3.5 w-3.5" />{:else}<Copy class="h-3.5 w-3.5" />{/if}
							{copiedJoin ? 'Copied' : 'Copy Command'}
						</button>
					</div>
					<p class="text-xs" style="color: var(--text-muted);">
						Ensure cluster ports <code class="font-mono">4647/tcp</code> (Raft),
						<code class="font-mono">4648/tcp</code> (mTLS internal), and
						<code class="font-mono">4649/tcp+udp</code> (Plasma gossip) are reachable on the new host.
					</p>
					<pre
						class="overflow-x-auto rounded-lg border p-3 font-mono text-xs"
						style="background: var(--bg-inset); border-color: var(--border);"
					>{joinSnippet}</pre>
				</div>

				<!-- Step 3 -->
				{#if lastAddedPeer}
					<div
						class="flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3"
						style={joinedPendingNode
							? 'border-color: var(--success-text); background: var(--success-bg);'
							: 'border-color: var(--border); background: var(--bg-raised);'}
					>
						<div class="flex items-center gap-2.5 text-xs">
							<span
								class="inline-flex h-5 w-5 items-center justify-center rounded-full text-xs font-bold"
								style="background: var(--accent); color: var(--on-accent);"
							>
								3
							</span>
							{#if joinedPendingNode}
								<CheckCircle2 class="h-4 w-4" style="color: var(--success-text);" />
								<span class="font-semibold" style="color: var(--success-text);">
									Connected &amp; Voting! Node <code class="font-mono">{joinedPendingNode.id}</code> appeared live in the fleet.
								</span>
							{:else}
								<Clock class="h-4 w-4" style="color: var(--text-muted);" />
								<span>
									Waiting for <code class="font-mono font-semibold">{lastAddedPeer.label || lastAddedPeer.ip}</code> to join the cluster (updates automatically via SSE)…
								</span>
							{/if}
						</div>
						<button
							type="button"
							class="btn btn-sm btn-ghost"
							onclick={() => (lastAddedPeer = null)}
						>
							Dismiss
						</button>
					</div>
				{/if}

				<!-- Explicit Allowed Peers Table -->
				<div class="space-y-2 border-t pt-4" style="border-color: var(--border);">
					<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
						Explicitly Authorized Peer IPs ({allowlist.allowed_peers.length})
					</h3>
					<div class="overflow-x-auto rounded-lg border" style="border-color: var(--border);">
						<table class="w-full border-collapse text-left text-xs">
							<thead>
								<tr
									class="border-b uppercase tracking-wider"
									style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
								>
									<th class="px-3.5 py-2">IP / CIDR</th>
									<th class="px-3.5 py-2">Label</th>
									<th class="hidden px-3.5 py-2 sm:table-cell">Added By</th>
									<th class="hidden px-3.5 py-2 md:table-cell">Added At</th>
									<th class="px-3.5 py-2 text-right">Actions</th>
								</tr>
							</thead>
							<tbody class="divide-y" style="border-color: var(--border);">
								{#if allowlist.allowed_peers.length === 0}
									<tr>
										<td colspan="5" class="px-3.5 py-4 text-center" style="color: var(--text-muted);">
											No explicit allowlist entries. Registered edge node IPs are allowed automatically.
										</td>
									</tr>
								{:else}
									{#each allowlist.allowed_peers as peer, idx (`${peer.ip}-${idx}`)}
										<tr>
											<td class="px-3.5 py-2.5 font-mono font-semibold">{peer.ip}</td>
											<td class="px-3.5 py-2.5">{peer.label || '—'}</td>
											<td class="hidden px-3.5 py-2.5 font-mono sm:table-cell" style="color: var(--text-muted);">
												{peer.added_by || '—'}
											</td>
											<td class="hidden px-3.5 py-2.5 md:table-cell" style="color: var(--text-muted);">
												{formatDateTime(peer.added_at)}
											</td>
											<td class="px-3.5 py-2.5 text-right">
												<div class="inline-flex items-center gap-1">
													<button
														type="button"
														class="btn btn-sm btn-ghost"
														onclick={() => {
															editPeer = peer;
															editPeerLabel = peer.label ?? '';
														}}
													>
														<Pencil class="h-3.5 w-3.5" />
														Label
													</button>
													<button
														type="button"
														class="btn btn-sm btn-danger-ghost"
														onclick={() => handleRevokePeer(peer)}
													>
														<Trash2 class="h-3.5 w-3.5" />
														Revoke
													</button>
												</div>
											</td>
										</tr>
									{/each}
								{/if}
							</tbody>
						</table>
					</div>

					<!-- Expandable Effective Cluster IPs -->
					<div class="rounded-lg border" style="border-color: var(--border); background: var(--bg-raised);">
						<button
							type="button"
							class="flex w-full items-center justify-between px-4 py-2.5 text-left text-xs font-semibold"
							aria-expanded={showEffectiveIps}
							onclick={() => (showEffectiveIps = !showEffectiveIps)}
						>
							<span>Effective Cluster IPs ({allowlist.effective_ips.length})</span>
							{#if showEffectiveIps}
								<ChevronUp class="h-4 w-4" />
							{:else}
								<ChevronDown class="h-4 w-4" />
							{/if}
						</button>
						{#if showEffectiveIps}
							<div class="flex flex-wrap gap-1.5 border-t px-4 py-3" style="border-color: var(--border);">
								{#each allowlist.effective_ips as ip, idx (`${ip}-${idx}`)}
									<Badge variant="neutral" mono>{ip}</Badge>
								{/each}
							</div>
						{/if}
					</div>
				</div>
			</div>
		</CollapsibleSection>
	{/if}

	<!-- Live Node Cards -->
	<div>
		<h2 class="mb-3 text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
			Cluster Fleet ({mergedNodes.length})
		</h2>

		{#if loading && mergedNodes.length === 0}
			<div class="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
				{#each [1, 2, 3] as _}
					<div class="card h-44 animate-pulse" style="background: var(--bg-raised);"></div>
				{/each}
			</div>
		{:else if mergedNodes.length === 0}
			<div class="card p-6 text-center text-sm" style="color: var(--text-muted);">
				No edge nodes registered yet.
			</div>
		{:else}
			<div class="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
				{#each mergedNodes as node (node.id)}
					{@const accent = nodeColor(node.id)}
					<div class="card overflow-hidden">
						<div class="h-1.5 w-full" style="background: {accent};"></div>
						<div class="space-y-3 p-4">
							<div class="flex items-start justify-between gap-2">
								<div>
									<div class="flex items-center gap-2">
										<span class="h-2.5 w-2.5 rounded-full" style="background: {accent};"></span>
										<h3 class="font-mono text-base font-bold">{node.id}</h3>
									</div>
									<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
										{formatNodeRegion(node)}
									</p>
								</div>
								<div class="flex flex-wrap justify-end gap-1">
									{#if node.raft_role === 'leader'}
										<Badge variant="primary">
											<Crown class="h-3 w-3" />
											Leader
										</Badge>
									{:else}
										<Badge variant="neutral">{node.raft_role}</Badge>
									{/if}
									{#if node.draining}
										<Badge variant="warning" dot>Draining</Badge>
									{:else if node.healthy}
										<Badge variant="success" dot>Healthy</Badge>
									{:else}
										<Badge variant="danger" dot>Unhealthy</Badge>
									{/if}
								</div>
							</div>

							<dl class="space-y-1.5 border-t pt-2.5 text-xs" style="border-color: var(--border);">
								<div class="flex justify-between gap-2">
									<dt style="color: var(--text-muted);">Raft Address</dt>
									<dd class="font-mono">{node.raft_address || '—'}</dd>
								</div>
								<div class="flex justify-between gap-2">
									<dt style="color: var(--text-muted);">Public IPv4</dt>
									<dd class="font-mono">{node.public_ip || '—'}</dd>
								</div>
								{#if node.public_ipv6}
									<div class="flex justify-between gap-2">
										<dt style="color: var(--text-muted);">Public IPv6</dt>
										<dd class="truncate font-mono">{node.public_ipv6}</dd>
									</div>
								{/if}
								<div class="flex justify-between gap-2">
									<dt style="color: var(--text-muted);">Joined</dt>
									<dd>{formatDateTime(node.joined_at)}</dd>
								</div>
							</dl>

							{#if authStore.isAdmin}
								<div
									class="flex flex-wrap items-center justify-between gap-2 border-t pt-3"
									style="border-color: var(--border);"
								>
									<div class="flex flex-wrap items-center gap-1.5">
										<button
											type="button"
											class="btn btn-sm btn-secondary"
											disabled={busyNode === node.id}
											onclick={() => handleToggleDrain(node)}
										>
											{#if node.draining}
												<PlayCircle class="h-3.5 w-3.5" />
												Resume
											{:else}
												<PauseCircle class="h-3.5 w-3.5" />
												Drain
											{/if}
										</button>
										<button
											type="button"
											class="btn btn-sm btn-ghost"
											onclick={() => openEditRegion(node)}
										>
											<MapPin class="h-3.5 w-3.5" />
											Edit Region
										</button>
									</div>
									<button
										type="button"
										class="btn btn-sm btn-danger-ghost"
										disabled={busyNode === node.id || node.raft_role === 'leader'}
										title={node.raft_role === 'leader'
											? 'Transfer leadership before removing the current leader'
											: 'Remove Raft voter and emit NODE_LEAVE'}
										onclick={() => handleRemoveVoter(node)}
									>
										<UserMinus class="h-3.5 w-3.5" />
										Remove Voter
									</button>
								</div>
							{/if}
						</div>
					</div>
				{/each}
			</div>
		{/if}
	</div>
</div>

<Modal
	open={Boolean(editPeer)}
	title="Edit Peer Label"
	subtitle={editPeer?.ip ?? ''}
	size="sm"
	onClose={() => (editPeer = null)}
>
	<form id="edit-peer-label-form" class="space-y-4" onsubmit={handleUpdatePeerLabel}>
		<div>
			<label class="label" for="edit-pl-input">Label</label>
			<input
				id="edit-pl-input"
				class="input"
				placeholder="edge-eu-central-1"
				bind:value={editPeerLabel}
			/>
		</div>
	</form>
	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (editPeer = null)}>
			Cancel
		</button>
		<button
			type="submit"
			form="edit-peer-label-form"
			class="btn btn-primary"
			disabled={savingPeerLabel}
		>
			{savingPeerLabel ? 'Saving…' : 'Save Label'}
		</button>
	{/snippet}
</Modal>

<Modal
	open={Boolean(editRegionNode)}
	title="Edit Node Region"
	subtitle={editRegionNode ? `Update geographic metadata for ${editRegionNode.id}` : ''}
	size="sm"
	onClose={() => (editRegionNode = null)}
>
	<form id="edit-node-region-form" class="space-y-4" onsubmit={handleSaveRegion}>
		{#if regionError}
			<div
				class="rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{regionError}
			</div>
		{/if}

		<div>
			<label class="label" for="edit-nr-location">Location / City</label>
			<input
				id="edit-nr-location"
				class="input"
				placeholder="e.g. Frankfurt, Singapore, New York"
				bind:value={editRegionLocation}
			/>
		</div>

		<div>
			<label class="label" for="edit-nr-continent">Continent</label>
			<FilterableSelect
				id="edit-nr-continent"
				clearable
				placeholder="Select continent…"
				options={CONTINENT_OPTIONS}
				bind:value={editRegionContinent}
			/>
		</div>

		<div>
			<label class="label" for="edit-nr-country">Country (2-letter ISO code)</label>
			<input
				id="edit-nr-country"
				class="input font-mono uppercase"
				maxlength="2"
				placeholder="e.g. DE, SG, US"
				bind:value={editRegionCountry}
			/>
			<p class="field-hint">Used for GeoDNS routing and fleet regional grouping.</p>
		</div>
	</form>
	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (editRegionNode = null)}>
			Cancel
		</button>
		<button
			type="submit"
			form="edit-node-region-form"
			class="btn btn-primary"
			disabled={savingRegion}
		>
			{savingRegion ? 'Saving…' : 'Save Region'}
		</button>
	{/snippet}
</Modal>
