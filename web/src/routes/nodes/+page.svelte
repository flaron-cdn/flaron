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
		SlidersHorizontal
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { authStore } from '$lib/auth.svelte';
	import { sseStore } from '$lib/sse.svelte';
	import { nodeColor } from '$lib/theme.svelte';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatBytes, formatDateTime, formatNodeRegion } from '$lib/format';
	import {
		Badge,
		ByteInput,
		CollapsibleSection,
		FilterableSelect,
		Modal,
		PageHeader,
		SlideOver,
		StatCard,
		ToggleSwitch
	} from '$lib/components';
	import type { SelectOption } from '$lib/components';
	import type {
		AllowedPeer,
		AllowedPeersListResponse,
		ClusterStatusResponse,
		EdgeNode,
		LogLevel,
		TriState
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
		cache_max_bytes?: number;
		cache_max_entry_bytes?: number;
		cache_enabled?: TriState;
		log_level?: LogLevel;
		ipv6_egress_capable?: TriState;
		speed_probes_enabled?: TriState;
		webrtc_probes_enabled?: TriState;
		rum_collection_enabled?: TriState;
		fetch_proxy_enabled?: TriState;
		comet_enabled?: TriState;
		comet_cache_max_bytes?: number;
		comet_cache_max_files?: number;
		comet_shield_eligible?: TriState;
		tor_onion_eligible?: TriState;
	}

	const CONTINENT_OPTIONS: SelectOption[] = [
		{ value: 'AF', label: 'Africa', badge: 'AF' },
		{ value: 'AN', label: 'Antarctica', badge: 'AN' },
		{ value: 'AS', label: 'Asia', badge: 'AS' },
		{ value: 'EU', label: 'Europe', badge: 'EU' },
		{ value: 'NA', label: 'North America', badge: 'NA' },
		{ value: 'OC', label: 'Oceania', badge: 'OC' },
		{ value: 'SA', label: 'South America', badge: 'SA' }
	];

	const TRISTATE_CLUSTER_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Inherit Cluster Default', description: 'Follows Cluster Settings or host fallback' },
		{ value: 'enabled', label: 'Enabled', description: 'Force enabled on this edge node' },
		{ value: 'disabled', label: 'Disabled', description: 'Force disabled on this edge node' }
	];

	const TOR_ONION_ELIGIBLE_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Inherit / Auto', description: 'Eligible automatically whenever a Tor control socket is connected' },
		{ value: 'enabled', label: 'Enabled', description: 'Allow this node to host v3 .onion Single Onion services' },
		{ value: 'disabled', label: 'Disabled', description: 'Prevent this node from hosting or receiving .onion service keys' }
	];

	const IPV6_EGRESS_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Auto-Detect (Inherit)', description: 'Enabled automatically when node has a Public IPv6 address' },
		{ value: 'enabled', label: 'Enabled (IPv6 Egress Available)', description: 'Allow dialing IPv6 origins from this node' },
		{ value: 'disabled', label: 'Disabled (IPv4 Only)', description: 'Prevent dialing IPv6 origins even if origins prefer IPv6' }
	];

	const LOG_LEVEL_OPTIONS: SelectOption[] = [
		{ value: '', label: 'Inherit Default', description: 'Use host bootstrap log level (typically info)' },
		{ value: 'debug', label: 'Debug', description: 'Verbose diagnostics — hot-reloads immediately with no restart' },
		{ value: 'info', label: 'Info', description: 'Standard operational logs' },
		{ value: 'warn', label: 'Warn', description: 'Warnings and errors only' },
		{ value: 'error', label: 'Error', description: 'Errors only' }
	];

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

	// Configure Node SlideOver state
	let cfgNode = $state<MergedNode | null>(null);
	let cfgLocation = $state('');
	let cfgContinent = $state('');
	let cfgCountry = $state('');
	let cfgDraining = $state(false);
	let cfgIpv6Egress = $state<string>('');
	let cfgCacheEnabled = $state<string>('');
	let cfgCacheMaxBytes = $state(0);
	let cfgCacheMaxEntryBytes = $state(0);
	let cfgLogLevel = $state<string>('');
	let cfgSpeedProbes = $state<string>('');
	let cfgWebrtcProbes = $state<string>('');
	let cfgRumCollection = $state<string>('');
	let cfgFetchProxy = $state<string>('');
	let cfgCometEnabled = $state<string>('');
	let cfgCometMaxBytes = $state(0);
	let cfgCometMaxFiles = $state(0);
	let cfgCometShieldEligible = $state<string>('');
	let cfgTorOnionEligible = $state<string>('');
	let cfgCacheOpen = $state(false);
	let cfgCometOpen = $state(false);
	let cfgProbesOpen = $state(false);
	let savingConfig = $state(false);
	let cfgError = $state('');

	let cfgCometSummary = $derived.by(() => {
		const parts: string[] = [];
		if (cfgCometEnabled === 'disabled') parts.push('Disabled');
		else if (cfgCometEnabled === 'enabled') parts.push('Enabled');
		if (cfgCometMaxBytes > 0) parts.push(`Quota ${formatBytes(cfgCometMaxBytes)}`);
		if (cfgCometMaxFiles > 0) parts.push(`${cfgCometMaxFiles.toLocaleString()} files`);
		if (cfgCometShieldEligible === 'disabled') parts.push('Peer Shield: Off');
		else if (cfgCometShieldEligible === 'enabled') parts.push('Peer Shield: Eligible');
		return parts.length > 0 ? parts.join(' · ') : 'Cluster / Host defaults';
	});

	let cfgCacheSummary = $derived.by(() => {
		const parts: string[] = [];
		if (cfgCacheEnabled === 'disabled') parts.push('Disabled');
		else if (cfgCacheEnabled === 'enabled') parts.push('Enabled');
		if (cfgCacheMaxBytes > 0) parts.push(`Max ${formatBytes(cfgCacheMaxBytes)}`);
		if (cfgCacheMaxEntryBytes > 0) parts.push(`Entry ${formatBytes(cfgCacheMaxEntryBytes)}`);
		return parts.length > 0 ? parts.join(' · ') : 'Cluster / Host defaults';
	});

	let cfgProbesSummary = $derived.by(() => {
		const overrides: string[] = [];
		if (cfgSpeedProbes) overrides.push(`Speed: ${cfgSpeedProbes}`);
		if (cfgWebrtcProbes) overrides.push(`WebRTC: ${cfgWebrtcProbes}`);
		if (cfgRumCollection) overrides.push(`RUM: ${cfgRumCollection}`);
		if (cfgFetchProxy) overrides.push(`Fetch: ${cfgFetchProxy}`);
		if (cfgTorOnionEligible) overrides.push(`Tor Onion: ${cfgTorOnionEligible}`);
		return overrides.length > 0 ? overrides.join(' · ') : 'All inheriting defaults';
	});

	function openConfigureNode(node: MergedNode) {
		cfgNode = node;
		cfgLocation = node.location ?? '';
		cfgContinent = (node.continent ?? '').toUpperCase();
		cfgCountry = (node.country ?? '').toUpperCase();
		cfgDraining = Boolean(node.draining);
		cfgIpv6Egress = node.ipv6_egress_capable ?? '';
		cfgCacheEnabled = node.cache_enabled ?? '';
		cfgCacheMaxBytes = node.cache_max_bytes ?? 0;
		cfgCacheMaxEntryBytes = node.cache_max_entry_bytes ?? 0;
		cfgLogLevel = node.log_level ?? '';
		cfgSpeedProbes = node.speed_probes_enabled ?? '';
		cfgWebrtcProbes = node.webrtc_probes_enabled ?? '';
		cfgRumCollection = node.rum_collection_enabled ?? '';
		cfgFetchProxy = node.fetch_proxy_enabled ?? '';
		cfgCometEnabled = node.comet_enabled ?? '';
		cfgCometMaxBytes = node.comet_cache_max_bytes ?? 0;
		cfgCometMaxFiles = node.comet_cache_max_files ?? 0;
		cfgCometShieldEligible = node.comet_shield_eligible ?? '';
		cfgTorOnionEligible = node.tor_onion_eligible ?? '';
		cfgCacheOpen = Boolean(cfgCacheEnabled || cfgCacheMaxBytes > 0 || cfgCacheMaxEntryBytes > 0);
		cfgCometOpen = Boolean(
			cfgCometEnabled || cfgCometMaxBytes > 0 || cfgCometMaxFiles > 0 || cfgCometShieldEligible
		);
		cfgProbesOpen = Boolean(
			cfgSpeedProbes || cfgWebrtcProbes || cfgRumCollection || cfgFetchProxy || cfgTorOnionEligible
		);
		cfgError = '';
	}

	async function handleSaveNodeConfig(e: SubmitEvent) {
		e.preventDefault();
		if (!cfgNode) return;
		cfgError = '';
		const country = cfgCountry.trim().toUpperCase();
		if (country && !/^[A-Z]{2}$/.test(country)) {
			cfgError = 'Country must be a 2-letter ISO-3166 alpha-2 code (e.g. US, AU, DE) or empty.';
			return;
		}
		savingConfig = true;
		try {
			await api.put(`/api/v1/edges/${enc(cfgNode.id)}`, {
				location: cfgLocation.trim(),
				continent: cfgContinent.trim().toUpperCase(),
				country,
				draining: cfgDraining,
				ipv6_egress_capable: cfgIpv6Egress,
				cache_enabled: cfgCacheEnabled,
				cache_max_bytes: Math.max(0, Number(cfgCacheMaxBytes) || 0),
				cache_max_entry_bytes: Math.max(0, Number(cfgCacheMaxEntryBytes) || 0),
				log_level: cfgLogLevel,
				speed_probes_enabled: cfgSpeedProbes,
				webrtc_probes_enabled: cfgWebrtcProbes,
				rum_collection_enabled: cfgRumCollection,
				fetch_proxy_enabled: cfgFetchProxy,
				comet_enabled: cfgCometEnabled,
				comet_cache_max_bytes: Math.max(0, Number(cfgCometMaxBytes) || 0),
				comet_cache_max_files: Math.max(0, Number(cfgCometMaxFiles) || 0),
				comet_shield_eligible: cfgCometShieldEligible,
				tor_onion_eligible: cfgTorOnionEligible
			});
			toastStore.success(`Updated live configuration for "${cfgNode.id}".`);
			cfgNode = null;
			await loadAll();
		} catch (err) {
			cfgError = err instanceof ApiError ? err.message : 'Failed to update node configuration';
		} finally {
			savingConfig = false;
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
				healthy: e.healthy ?? true,
				cache_max_bytes: e.cache_max_bytes,
				cache_max_entry_bytes: e.cache_max_entry_bytes,
				cache_enabled: e.cache_enabled,
				log_level: e.log_level,
				ipv6_egress_capable: e.ipv6_egress_capable,
				speed_probes_enabled: e.speed_probes_enabled,
				webrtc_probes_enabled: e.webrtc_probes_enabled,
				rum_collection_enabled: e.rum_collection_enabled,
				fetch_proxy_enabled: e.fetch_proxy_enabled,
				comet_enabled: e.comet_enabled,
				comet_cache_max_bytes: e.comet_cache_max_bytes,
				comet_cache_max_files: e.comet_cache_max_files,
				comet_shield_eligible: e.comet_shield_eligible,
				tor_onion_eligible: e.tor_onion_eligible
			});
		}
		for (const n of sseStore.data?.nodes ?? []) {
			const existing = map.get(n.id);
			map.set(n.id, {
				...(existing ?? {}),
				id: n.id,
				location: existing?.location || n.location,
				public_ip: n.public_ip || existing?.public_ip,
				public_ipv6: n.public_ipv6 || existing?.public_ipv6,
				raft_address: n.raft_address || existing?.raft_address,
				continent: existing?.continent || n.continent,
				country: existing?.country || n.country,
				joined_at: n.joined_at || existing?.joined_at,
				raft_role: n.raft_role || existing?.raft_role || 'follower',
				draining: Boolean(n.draining || existing?.draining),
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

	function nodeOverrideTags(node: MergedNode): string[] {
		const tags: string[] = [];
		if (node.log_level) tags.push(`Log: ${node.log_level}`);
		if (node.cache_enabled === 'disabled') tags.push('Cache: Off');
		else if (node.cache_max_bytes && node.cache_max_bytes > 0) {
			tags.push(`Cache: ${formatBytes(node.cache_max_bytes)}`);
		}
		if (node.ipv6_egress_capable === 'disabled') tags.push('IPv4 Only');
		else if (node.ipv6_egress_capable === 'enabled') tags.push('IPv6 Forced');
		if (node.fetch_proxy_enabled === 'disabled') tags.push('Fetch: Off');
		if (node.speed_probes_enabled === 'disabled') tags.push('Speed: Off');
		if (node.webrtc_probes_enabled === 'disabled') tags.push('WebRTC: Off');
		if (node.rum_collection_enabled === 'disabled') tags.push('RUM: Off');
		if (node.comet_enabled === 'disabled') tags.push('Comet: Off');
		else if (node.comet_cache_max_bytes && node.comet_cache_max_bytes > 0) {
			tags.push(`Comet: ${formatBytes(node.comet_cache_max_bytes)}`);
		}
		if (node.comet_shield_eligible === 'disabled') tags.push('Comet Shield: Off');
		if (node.tor_onion_eligible === 'enabled') tags.push('Tor: Eligible');
		else if (node.tor_onion_eligible === 'disabled') tags.push('Tor: Off');
		return tags;
	}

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
				? `Node "${node.id}" will return 503 on health probes and persist its draining state in Raft across restarts.`
				: `Node "${node.id}" will clear its persisted draining state, return 200 OK on health probes, and resume serving live traffic.`,
			confirmLabel: next ? 'Drain Node' : 'Resume Node',
			danger: next
		});
		if (!ok) return;

		busyNode = node.id;
		try {
			await api.post(`/api/v1/nodes/${enc(node.id)}/drain`, { draining: next });
			toastStore.success(`Node "${node.id}" is now ${next ? 'draining (persisted)' : 'active'}.`);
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
		subtitle="Live edge fleet health, per-node cache/logging/probe configuration, persisted draining, and cluster peer authorization."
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
					{@const overrides = nodeOverrideTags(node)}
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

							{#if overrides.length > 0}
								<div class="flex flex-wrap gap-1 border-t pt-2.5" style="border-color: var(--border);">
									{#each overrides as tag, idx (`${node.id}-ov-${idx}`)}
										<Badge variant="neutral" mono>{tag}</Badge>
									{/each}
								</div>
							{/if}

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
											onclick={() => openConfigureNode(node)}
										>
											<SlidersHorizontal class="h-3.5 w-3.5" />
											Configure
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

<!-- Edit Peer Label Modal -->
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

<!-- Configure Edge Node SlideOver -->
<SlideOver
	open={Boolean(cfgNode)}
	title={cfgNode ? `Configure ${cfgNode.id}` : 'Configure Edge Node'}
	subtitle="Per-node Raft settings hot-reload live on this PoP and persist across restarts."
	wide
	onClose={() => (cfgNode = null)}
>
	{#if cfgNode}
		<form id="configure-node-form" class="space-y-5" onsubmit={handleSaveNodeConfig}>
			{#if cfgError}
				<div
					class="rounded-lg border px-3 py-2 text-xs"
					style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
					role="alert"
				>
					{cfgError}
				</div>
			{/if}

			<!-- Geographic Region -->
			<div class="space-y-3">
				<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
					Geographic Region
				</h3>
				<div>
					<label class="label" for="cfg-nr-location">Location / City</label>
					<input
						id="cfg-nr-location"
						class="input"
						placeholder="e.g. Frankfurt, Singapore, New York"
						bind:value={cfgLocation}
					/>
				</div>
				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div>
						<label class="label" for="cfg-nr-continent">Continent</label>
						<FilterableSelect
							id="cfg-nr-continent"
							clearable
							placeholder="Select continent…"
							options={CONTINENT_OPTIONS}
							bind:value={cfgContinent}
						/>
					</div>
					<div>
						<label class="label" for="cfg-nr-country">Country (2-letter ISO)</label>
						<input
							id="cfg-nr-country"
							class="input font-mono uppercase"
							maxlength="2"
							placeholder="e.g. DE, SG, US"
							bind:value={cfgCountry}
						/>
					</div>
				</div>
			</div>

			<!-- Traffic, Drain & Diagnostics -->
			<div class="space-y-3 border-t pt-4" style="border-color: var(--border);">
				<h3 class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
					Traffic, Egress &amp; Diagnostics
				</h3>

				<ToggleSwitch
					id="cfg-draining"
					label="Persist Drain State (Maintenance Mode)"
					description="Returns 503 on health probes and stays drained in Raft even if the node restarts."
					tone="danger"
					bind:checked={cfgDraining}
				/>

				<div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
					<div>
						<label class="label" for="cfg-ipv6-egress">IPv6 Egress Capability</label>
						<FilterableSelect
							id="cfg-ipv6-egress"
							options={IPV6_EGRESS_OPTIONS}
							bind:value={cfgIpv6Egress}
						/>
					</div>
					<div>
						<label class="label" for="cfg-log-level">Live Log Level</label>
						<FilterableSelect
							id="cfg-log-level"
							options={LOG_LEVEL_OPTIONS}
							bind:value={cfgLogLevel}
						/>
					</div>
				</div>
			</div>

			<!-- Memory & Edge Cache Budget -->
			<CollapsibleSection
				title="Memory & Edge Cache Budget"
				subtitle="Tune RAM cache limits or disable caching on this specific node without restarting."
				summary={cfgCacheSummary}
				bind:open={cfgCacheOpen}
			>
				<div class="space-y-4">
					<div>
						<label class="label" for="cfg-cache-enabled">Edge Proxy Cache</label>
						<FilterableSelect
							id="cfg-cache-enabled"
							options={TRISTATE_CLUSTER_OPTIONS}
							bind:value={cfgCacheEnabled}
						/>
					</div>
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<ByteInput
							id="cfg-cache-max"
							label="Max Cache RAM"
							defaultUnit="MiB"
							allowZeroDefault
							hint="0 = inherit host / default (128 MiB). Shrinking evicts excess LRU entries live."
							bind:value={cfgCacheMaxBytes}
						/>
						<ByteInput
							id="cfg-cache-entry"
							label="Max Single Entry Size"
							defaultUnit="MiB"
							allowZeroDefault
							hint="0 = inherit host / default (10 MiB)."
							bind:value={cfgCacheMaxEntryBytes}
						/>
					</div>
				</div>
			</CollapsibleSection>

			<!-- Media Cache (Comet) Disk Budget -->
			<CollapsibleSection
				title="Media Cache (Comet)"
				subtitle="Configure per-node SSD cache quota, file ceiling, and peer origin-shield eligibility for Comet."
				summary={cfgCometSummary}
				bind:open={cfgCometOpen}
			>
				<div class="space-y-4">
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="cfg-comet-enabled">Comet Media Cache</label>
							<FilterableSelect
								id="cfg-comet-enabled"
								options={TRISTATE_CLUSTER_OPTIONS}
								bind:value={cfgCometEnabled}
							/>
						</div>
						<div>
							<label class="label" for="cfg-comet-shield">Peer Origin-Shield Eligible</label>
							<FilterableSelect
								id="cfg-comet-shield"
								options={TRISTATE_CLUSTER_OPTIONS}
								bind:value={cfgCometShieldEligible}
							/>
							<p class="field-hint">Whether peer nodes may pull Comet misses from this node.</p>
						</div>
					</div>
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<ByteInput
							id="cfg-comet-max-bytes"
							label="Max Disk Cache Quota"
							defaultUnit="GiB"
							allowZeroDefault
							hint="0 = inherit cluster default (or host env)."
							bind:value={cfgCometMaxBytes}
						/>
						<div>
							<label class="label" for="cfg-comet-max-files">Max Cached Files</label>
							<input
								id="cfg-comet-max-files"
								type="number"
								min="0"
								class="input font-mono"
								bind:value={cfgCometMaxFiles}
							/>
							<p class="field-hint">0 = unlimited (evict by disk quota &amp; TTL only).</p>
						</div>
					</div>
				</div>
			</CollapsibleSection>

			<!-- Node Capabilities & Probes -->
			<CollapsibleSection
				title="Node Capabilities & Probes"
				subtitle="Override synthetic probes, RUM beacon ingestion, outbound fetch proxy, and Tor Onion hosting on this PoP."
				summary={cfgProbesSummary}
				bind:open={cfgProbesOpen}
			>
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="cfg-speed-probes">Speed Probes</label>
						<FilterableSelect
							id="cfg-speed-probes"
							options={TRISTATE_CLUSTER_OPTIONS}
							bind:value={cfgSpeedProbes}
						/>
					</div>
					<div>
						<label class="label" for="cfg-webrtc-probes">WebRTC Probes</label>
						<FilterableSelect
							id="cfg-webrtc-probes"
							options={TRISTATE_CLUSTER_OPTIONS}
							bind:value={cfgWebrtcProbes}
						/>
					</div>
					<div>
						<label class="label" for="cfg-rum">RUM Collection</label>
						<FilterableSelect
							id="cfg-rum"
							options={TRISTATE_CLUSTER_OPTIONS}
							bind:value={cfgRumCollection}
						/>
					</div>
					<div>
						<label class="label" for="cfg-fetch-proxy">Outbound Fetch Proxy</label>
						<FilterableSelect
							id="cfg-fetch-proxy"
							options={TRISTATE_CLUSTER_OPTIONS}
							bind:value={cfgFetchProxy}
						/>
					</div>
					<div class="sm:col-span-2">
						<label class="label" for="cfg-tor-onion">Tor Onion Hosting Eligible</label>
						<FilterableSelect
							id="cfg-tor-onion"
							options={TOR_ONION_ELIGIBLE_OPTIONS}
							bind:value={cfgTorOnionEligible}
						/>
						<p class="field-hint">
							Controls whether this edge node may host v3 .onion services when a Tor control socket is available.
						</p>
					</div>
				</div>
			</CollapsibleSection>
		</form>
	{/if}

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (cfgNode = null)}>
			Cancel
		</button>
		<button
			type="submit"
			form="configure-node-form"
			class="btn btn-primary"
			disabled={savingConfig}
		>
			{savingConfig ? 'Saving…' : 'Save Node Configuration'}
		</button>
	{/snippet}
</SlideOver>
