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
		RefreshCw
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { sseStore } from '$lib/sse.svelte';
	import { nodeColor } from '$lib/theme.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatDateTime } from '$lib/format';
	import { Badge, Modal, StatCard } from '$lib/components';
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

	// Allowlist form
	let newPeerIp = $state('');
	let newPeerLabel = $state('');
	let addingPeer = $state(false);
	let peerError = $state('');
	let showEffectiveIps = $state(false);
	let copiedJoin = $state(false);

	// Edit peer label modal
	let editPeer = $state<AllowedPeer | null>(null);
	let editPeerLabel = $state('');
	let savingPeerLabel = $state(false);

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

	// Merge live SSE nodes with REST edges so cards update continuously via SSE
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

	let leaderAddr = $derived(
		allowlist.leader_raft_address || clusterStatus?.leader_addr || '<leader-raft-ip>:4647'
	);

	let joinSnippet = $derived(
		`flaron join \\\n  --node-id edge-new-1 \\\n  --join ${leaderAddr} \\\n  --public-ip <NODE_PUBLIC_IPV4>`
	);

	async function copyJoinSnippet() {
		await navigator.clipboard.writeText(joinSnippet);
		copiedJoin = true;
		setTimeout(() => (copiedJoin = false), 1500);
	}

	async function handleToggleDrain(node: MergedNode) {
		const next = !node.draining;
		const ok = await confirmStore.ask({
			title: `${next ? 'Drain' : 'Undrain'} node "${node.id}"?`,
			message: next
				? `Node "${node.id}" will return 503 on health checks so traffic drains gracefully.`
				: `Node "${node.id}" will return 200 OK on health checks and resume serving edge traffic.`,
			confirmLabel: next ? 'Drain Node' : 'Undrain Node',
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
				'The current Raft leader will step down and transfer leadership to another healthy voter.',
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
		const ok = await confirmStore.ask({
			title: `Remove Raft voter "${node.id}"?`,
			message:
				'This removes the node from the Raft voting quorum and proposes NODE_LEAVE to remove it from the cluster registry and peer filter.',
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
		if (!ip) {
			peerError = 'IPv4, IPv6, or CIDR range is required.';
			return;
		}
		addingPeer = true;
		try {
			await api.post('/api/v1/cluster/allowed-peers', {
				ip,
				label: newPeerLabel.trim()
			});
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
			title: `Revoke peer authorization for "${peer.ip}"?`,
			message:
				'Cluster ports (:4647/:4648/:4649) will immediately silent-drop traffic from this IP unless it belongs to a registered cluster node.',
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
	<title>Edge Nodes &amp; Peers · Flaron Admin</title>
</svelte:head>

<div class="space-y-6">
	<div class="flex flex-wrap items-center justify-between gap-4">
		<div>
			<div class="flex flex-wrap items-center gap-2">
				<h1 class="text-2xl font-bold tracking-tight">Edge Nodes &amp; Peer Allowlist</h1>
				<Badge variant={sseStore.connected ? 'success' : 'warning'} dot>
					{sseStore.freshnessLabel}
				</Badge>
			</div>
			<p class="mt-1 text-sm" style="color: var(--text-muted);">
				Monitor live Raft cluster membership, drain/undrain edge nodes, transfer leadership, and authorize new peer IPs.
			</p>
		</div>

		<div class="flex flex-wrap items-center gap-2">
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
			{/if}
		</div>
	</div>

	<div class="grid grid-cols-2 gap-4 lg:grid-cols-4">
		<StatCard
			label="Raft Leader"
			value={sseStore.data?.leader_id || clusterStatus?.leader || '—'}
			sub="Term #{sseStore.data?.raft_term ?? clusterStatus?.term ?? 0}"
			mono
			tone="primary"
		>
			{#snippet icon()}<Crown class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Edge Nodes"
			value={mergedNodes.length}
			sub="{sseStore.data?.voter_count ?? clusterStatus?.voters ?? 0} Raft voters"
		>
			{#snippet icon()}<Server class="h-4 w-4" />{/snippet}
		</StatCard>
		<StatCard
			label="Cluster Certs"
			value={sseStore.data?.cert_count ?? 0}
			sub={sseStore.data?.expiring_cert_count
				? `${sseStore.data.expiring_cert_count} expiring soon`
				: 'All healthy'}
			tone={(sseStore.data?.expiring_cert_count ?? 0) > 0 ? 'warning' : 'success'}
		/>
		<StatCard
			label="Effective Peer IPs"
			value={allowlist.effective_ips.length}
			sub="{allowlist.allowed_peers.length} explicit allowlist rules"
		>
			{#snippet icon()}<ShieldPlus class="h-4 w-4" />{/snippet}
		</StatCard>
	</div>

	<!-- Live Node Cards -->
	<div>
		<h2 class="mb-3 text-sm font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
			Cluster Nodes ({mergedNodes.length})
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
						<div class="p-4 space-y-3">
							<div class="flex items-start justify-between gap-2">
								<div>
									<div class="flex items-center gap-2">
										<span class="h-2.5 w-2.5 rounded-full" style="background: {accent};"></span>
										<h3 class="font-mono text-base font-bold">{node.id}</h3>
									</div>
									<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
										{[node.location, node.country, node.continent].filter(Boolean).join(' · ') ||
											'Edge Node'}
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
									<button
										type="button"
										class="btn btn-sm btn-secondary"
										disabled={busyNode === node.id}
										onclick={() => handleToggleDrain(node)}
									>
										{#if node.draining}
											<PlayCircle class="h-3.5 w-3.5" />
											Undrain
										{:else}
											<PauseCircle class="h-3.5 w-3.5" />
											Drain
										{/if}
									</button>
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

	<!-- Add / Authorize New Node Allowlist Card -->
	{#if authStore.isAdmin}
		<div class="card">
			<div class="card-header">
				<div>
					<h2 class="flex items-center gap-2 text-base font-semibold">
						<ShieldPlus class="h-4 w-4" style="color: var(--accent-text);" />
						Add / Authorize New Node (Cluster Peer IP Allowlist)
					</h2>
					<p class="mt-0.5 text-xs" style="color: var(--text-muted);">
						Cluster ports (:4647 Raft, :4648 Internal mTLS, :4649 Plasma gossip) silently drop unauthorized IPs. Authorize a new node's IPv4/IPv6 before running <code>flaron join</code>.
					</p>
				</div>
			</div>

			<div class="card-body space-y-5">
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
						<label class="label" for="peer-label">Operator Label (optional)</label>
						<input
							id="peer-label"
							class="input text-xs"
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

				<!-- Explicit Allowed Peers Table -->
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
										No explicit peer allowlist entries. Registered edge node IPs remain allowed automatically.
									</td>
								</tr>
							{:else}
								{#each allowlist.allowed_peers as peer (peer.ip)}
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
							{#each allowlist.effective_ips as ip (ip)}
								<Badge variant="neutral" mono>{ip}</Badge>
							{/each}
						</div>
					{/if}
				</div>

				<!-- Copyable flaron join snippet -->
				<div>
					<div class="mb-1.5 flex items-center justify-between">
						<span class="label !mb-0">Join Command Snippet</span>
						<button type="button" class="btn btn-sm btn-secondary" onclick={copyJoinSnippet}>
							{#if copiedJoin}<Check class="h-3.5 w-3.5" />{:else}<Copy class="h-3.5 w-3.5" />{/if}
							{copiedJoin ? 'Copied' : 'Copy Snippet'}
						</button>
					</div>
					<pre
						class="overflow-x-auto rounded-lg border p-3 font-mono text-xs"
						style="background: var(--bg-inset); border-color: var(--border);"
					>{joinSnippet}</pre>
				</div>
			</div>
		</div>
	{/if}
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
