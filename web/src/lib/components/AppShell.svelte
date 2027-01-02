<script lang="ts">
	import { tick, type Snippet } from 'svelte';
	import { page } from '$app/stores';
	import { goto } from '$app/navigation';
	import {
		LayoutDashboard,
		BarChart3,
		ShieldAlert,
		Globe,
		Server,
		Lock,
		Network,
		Zap,
		Cloud,
		Database,
		Cpu,
		Settings,
		Menu,
		X,
		Sun,
		Moon,
		Monitor,
		LogOut,
		PanelLeftClose,
		PanelLeftOpen,
		Key,
		KeyRound,
		ShieldCheck,
		Search,
		ChevronDown,
		User,
		ArrowRight
	} from 'lucide-svelte';
	import { authStore } from '$lib/auth.svelte';
	import { themeStore, type ThemePreference } from '$lib/theme.svelte';
	import { sseStore } from '$lib/sse.svelte';
	import { api, ApiError } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import type { DomainConfig } from '$lib/types';
	import Modal from './Modal.svelte';

	interface Props {
		children: Snippet;
	}

	let { children }: Props = $props();

	let collapsed = $state(false);
	let mobileOpen = $state(false);
	let accountMenuOpen = $state(false);
	let accountMenuEl = $state<HTMLDivElement | null>(null);

	let showPasswordModal = $state(false);
	let currentPassword = $state('');
	let newPassword = $state('');
	let confirmPassword = $state('');
	let pwError = $state('');
	let pwSaving = $state(false);

	// Command Palette (⌘K)
	let paletteOpen = $state(false);
	let paletteQuery = $state('');
	let paletteIdx = $state(0);
	let paletteInputEl = $state<HTMLInputElement | null>(null);
	let paletteDomains = $state<DomainConfig[]>([]);
	let paletteLoaded = $state(false);

	interface NavItem {
		label: string;
		href: string;
		icon: typeof LayoutDashboard;
		adminOnly?: boolean;
		exact?: boolean;
		matchPrefixes?: string[];
	}

	interface NavGroup {
		label: string;
		items: NavItem[];
	}

	const navGroups: NavGroup[] = [
		{
			label: 'Monitor',
			items: [
				{ label: 'Overview', href: '/', icon: LayoutDashboard, exact: true },
				{ label: 'Traffic & Analytics', href: '/analytics', icon: BarChart3 },
				{
					label: 'Security Center',
					href: '/security',
					icon: ShieldAlert,
					matchPrefixes: ['/waf', '/tor']
				}
			]
		},
		{
			label: 'Websites & Network',
			items: [
				{ label: 'Sites & Domains', href: '/domains', icon: Globe },
				{ label: 'Backend Origins', href: '/origins', icon: Server },
				{
					label: 'DNS & Routing',
					href: '/dns',
					icon: Network,
					matchPrefixes: ['/nameservers', '/georouting', '/sovereignty']
				},
				{ label: 'TLS Certificates', href: '/certs', icon: Lock },
				{ label: 'Identity & Access', href: '/halo', icon: KeyRound, adminOnly: true }
			]
		},
		{
			label: 'Build at the Edge',
			items: [
				{ label: 'Static Hosting (Nebula)', href: '/nebula', icon: Cloud },
				{
					label: 'Edge Rules & Functions',
					href: '/auroras',
					icon: Zap,
					matchPrefixes: ['/flares']
				},
				{
					label: 'Storage & Media Cache',
					href: '/quasar',
					icon: Database,
					matchPrefixes: ['/comet']
				}
			]
		},
		{
			label: 'Cluster & Admin',
			items: [
				{ label: 'Edge Nodes', href: '/nodes', icon: Cpu },
				{
					label: 'Settings & Access',
					href: '/settings',
					icon: Settings,
					adminOnly: true,
					matchPrefixes: ['/users', '/audit']
				}
			]
		}
	];

	function isActive(pathname: string, item: NavItem): boolean {
		if (item.exact) return pathname === item.href;
		if (item.href === '/') return pathname === '/';
		if (pathname === item.href || pathname.startsWith(item.href + '/')) return true;
		if (item.matchPrefixes) {
			return item.matchPrefixes.some((p) => pathname === p || pathname.startsWith(p + '/'));
		}
		return false;
	}

	let visibleGroups = $derived(
		navGroups
			.map((g) => ({
				...g,
				items: g.items.filter((i) => !i.adminOnly || authStore.isAdmin)
			}))
			.filter((g) => g.items.length > 0)
	);

	let operatorScopeLabel = $derived.by(() => {
		if (!authStore.user) return '';
		if (authStore.isAdmin) return 'Admin · Full Cluster';
		const domains = authStore.user.allowed_domains ?? [];
		if (domains.includes('*')) return 'Operator · All domains';
		const count = domains.length;
		return `Operator · ${count} ${count === 1 ? 'domain' : 'domains'}`;
	});

	interface PaletteItem {
		id: string;
		label: string;
		description: string;
		group: string;
		action: () => void;
	}

	let paletteItems = $derived.by<PaletteItem[]>(() => {
		const items: PaletteItem[] = [];
		for (const grp of visibleGroups) {
			for (const item of grp.items) {
				items.push({
					id: `nav-${item.href}`,
					label: item.label,
					description: item.href,
					group: 'Pages',
					action: () => {
						paletteOpen = false;
						goto(item.href);
					}
				});
			}
		}
		// Secondary sub-pages accessible directly
		const subPages: Array<{ label: string; href: string; adminOnly?: boolean }> = [
			{ label: 'Shield Profiles', href: '/security/profiles' },
			{ label: 'Global Firewall (WAF)', href: '/waf', adminOnly: true },
			{ label: 'Tor & Onion Services', href: '/tor' },
			{ label: 'Identity & Access (Halo)', href: '/halo', adminOnly: true },
			{ label: 'DNS Failover Pools', href: '/dns/pools' },
			{ label: 'Nameserver Groups', href: '/nameservers' },
			{ label: 'Geo-Routing Policies', href: '/georouting', adminOnly: true },
			{ label: 'Edge Sovereignty', href: '/sovereignty' },
			{ label: 'Edge Functions (Flares)', href: '/flares' },
			{ label: 'Object Storage (Quasar)', href: '/quasar' },
			{ label: 'Media Cache (Comet)', href: '/comet' },
			{ label: 'Static Hosting Deploy Keys', href: '/nebula/keys' },
			{ label: 'Account Security', href: '/account' },
			{ label: 'Users & API Keys', href: '/users', adminOnly: true },
			{ label: 'Audit Log', href: '/audit', adminOnly: true }
		];
		for (const sp of subPages) {
			if (sp.adminOnly && !authStore.isAdmin) continue;
			items.push({
				id: `sub-${sp.href}`,
				label: sp.label,
				description: sp.href,
				group: 'Pages',
				action: () => {
					paletteOpen = false;
					goto(sp.href);
				}
			});
		}
		for (const d of paletteDomains) {
			items.push({
				id: `dom-${d.domain}`,
				label: d.domain,
				description: d.redirect_to
					? `Redirect → ${d.redirect_to}`
					: d.origin
						? `Origin: ${d.origin}`
						: 'Site configuration',
				group: 'Sites & Domains',
				action: () => {
					paletteOpen = false;
					goto(`/domains/${encodeURIComponent(d.domain)}`);
				}
			});
		}
		items.push(
			{
				id: 'act-account-security',
				label: 'Account Security (Passkeys, MFA & Password)',
				description: 'Manage passkeys, authenticator app, recovery codes, and password',
				group: 'Actions',
				action: () => {
					paletteOpen = false;
					goto('/account');
				}
			},
			{
				id: 'act-theme',
				label: `Cycle Color Theme (currently ${themeStore.preference})`,
				description: 'Switch between Dark, Light, and System themes',
				group: 'Actions',
				action: () => {
					themeStore.cycle();
					paletteOpen = false;
				}
			}
		);

		const q = paletteQuery.trim().toLowerCase();
		if (!q) return items.slice(0, 18);
		return items
			.filter((i) => `${i.label} ${i.description} ${i.group}`.toLowerCase().includes(q))
			.slice(0, 20);
	});

	async function openPalette() {
		paletteQuery = '';
		paletteIdx = 0;
		paletteOpen = true;
		await tick();
		paletteInputEl?.focus();
		if (!paletteLoaded) {
			paletteLoaded = true;
			try {
				paletteDomains = await api.get<DomainConfig[]>('/api/v1/domains');
			} catch {
				// non-fatal
			}
		}
	}

	function onGlobalKeydown(e: KeyboardEvent) {
		if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
			e.preventDefault();
			if (paletteOpen) {
				paletteOpen = false;
			} else {
				openPalette();
			}
		} else if (e.key === 'Escape') {
			if (paletteOpen) paletteOpen = false;
			if (accountMenuOpen) accountMenuOpen = false;
		}
	}

	function onPaletteKeydown(e: KeyboardEvent) {
		if (e.key === 'ArrowDown') {
			e.preventDefault();
			if (paletteItems.length > 0) paletteIdx = (paletteIdx + 1) % paletteItems.length;
		} else if (e.key === 'ArrowUp') {
			e.preventDefault();
			if (paletteItems.length > 0) {
				paletteIdx = (paletteIdx - 1 + paletteItems.length) % paletteItems.length;
			}
		} else if (e.key === 'Enter') {
			e.preventDefault();
			paletteItems[paletteIdx]?.action();
		} else if (e.key === 'Escape') {
			e.preventDefault();
			e.stopPropagation();
			paletteOpen = false;
		}
	}

	$effect(() => {
		paletteQuery;
		paletteIdx = 0;
	});

	$effect(() => {
		if (!accountMenuOpen) return;
		const onDocDown = (e: MouseEvent) => {
			if (accountMenuEl && e.target instanceof Node && !accountMenuEl.contains(e.target)) {
				accountMenuOpen = false;
			}
		};
		document.addEventListener('mousedown', onDocDown, true);
		return () => document.removeEventListener('mousedown', onDocDown, true);
	});

	async function submitPasswordChange() {
		pwError = '';
		if (!currentPassword || !newPassword) {
			pwError = 'Both current and new password are required.';
			return;
		}
		if (newPassword.length < 12) {
			pwError = 'New password must be at least 12 characters.';
			return;
		}
		if (newPassword !== confirmPassword) {
			pwError = 'New passwords do not match.';
			return;
		}
		pwSaving = true;
		try {
			await api.put('/api/v1/me/password', {
				current_password: currentPassword,
				new_password: newPassword
			});
			toastStore.success('Password updated successfully.');
			showPasswordModal = false;
			currentPassword = '';
			newPassword = '';
			confirmPassword = '';
		} catch (err) {
			pwError = err instanceof ApiError ? err.message : 'Failed to update password.';
		} finally {
			pwSaving = false;
		}
	}

	const themeOptions: Array<{ value: ThemePreference; label: string; icon: typeof Sun }> = [
		{ value: 'light', label: 'Light', icon: Sun },
		{ value: 'dark', label: 'Dark', icon: Moon },
		{ value: 'system', label: 'System', icon: Monitor }
	];
</script>

<svelte:window onkeydown={onGlobalKeydown} />

<a class="skip-link" href="#main-content">Skip to content</a>

<div class="flex min-h-screen" style="background: var(--bg-canvas);">
	<!-- Mobile backdrop -->
	{#if mobileOpen}
		<button
			type="button"
			class="fixed inset-0 z-40 lg:hidden"
			style="background: var(--bg-overlay);"
			aria-label="Close navigation"
			onclick={() => (mobileOpen = false)}
		></button>
	{/if}

	<!-- Sidebar -->
	<aside
		class="fixed inset-y-0 left-0 z-50 flex flex-col border-r transition-all duration-150 lg:static lg:translate-x-0 {mobileOpen
			? 'translate-x-0'
			: '-translate-x-full'} {collapsed ? 'w-16' : 'w-60'}"
		style="background: var(--bg-surface); border-color: var(--border);"
		aria-label="Primary navigation"
	>
		<div
			class="flex h-14 shrink-0 items-center justify-between border-b px-3.5"
			style="border-color: var(--border);"
		>
			<a href="/" class="flex items-center gap-2.5 overflow-hidden">
				<img src="/logo.svg" alt="Flaron" class="h-7 w-7 shrink-0" />
				{#if !collapsed}
					<span
						class="font-mono text-sm font-bold tracking-widest uppercase"
						style="color: var(--text-primary);"
					>
						FLARON
					</span>
				{/if}
			</a>
			<button
				type="button"
				class="btn-ghost rounded p-1.5 lg:hidden"
				aria-label="Close navigation"
				onclick={() => (mobileOpen = false)}
			>
				<X class="h-4 w-4" />
			</button>
		</div>

		<nav class="flex-1 overflow-y-auto px-2 py-3">
			{#each visibleGroups as group (group.label)}
				<div class="mb-4">
					{#if !collapsed}
						<div
							class="mb-1 px-2.5 text-[11px] font-semibold uppercase tracking-wider"
							style="color: var(--text-muted);"
						>
							{group.label}
						</div>
					{/if}
					<ul class="space-y-0.5">
						{#each group.items as item (item.href)}
							{@const active = isActive($page.url.pathname, item)}
							{@const Icon = item.icon}
							<li>
								<a
									href={item.href}
									aria-current={active ? 'page' : undefined}
									title={collapsed ? item.label : undefined}
									onclick={() => (mobileOpen = false)}
									class="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors hover:bg-[var(--bg-hover)]"
									style={active
										? 'background: var(--accent-muted); color: var(--accent-text);'
										: 'color: var(--text-secondary);'}
								>
									<Icon class="h-4 w-4 shrink-0" />
									{#if !collapsed}
										<span class="truncate">{item.label}</span>
									{/if}
								</a>
							</li>
						{/each}
					</ul>
				</div>
			{/each}
		</nav>

		<div
			class="hidden shrink-0 border-t p-2 lg:flex lg:justify-end"
			style="border-color: var(--border);"
		>
			<button
				type="button"
				class="btn-ghost rounded-md p-2"
				aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
				onclick={() => (collapsed = !collapsed)}
			>
				{#if collapsed}
					<PanelLeftOpen class="h-4 w-4" />
				{:else}
					<PanelLeftClose class="h-4 w-4" />
				{/if}
			</button>
		</div>
	</aside>

	<!-- Main column -->
	<div class="flex min-w-0 flex-1 flex-col">
		<header
			class="sticky top-0 z-30 flex h-14 shrink-0 items-center justify-between gap-3 border-b px-4 lg:px-6"
			style="background: var(--bg-surface); border-color: var(--border);"
		>
			<div class="flex items-center gap-2.5">
				<button
					type="button"
					class="btn-ghost rounded-md p-1.5 lg:hidden"
					aria-label="Open navigation menu"
					aria-expanded={mobileOpen}
					onclick={() => (mobileOpen = !mobileOpen)}
				>
					<Menu class="h-5 w-5" />
				</button>

				<!-- Live Cluster SSE Status Pill (clickable to /nodes) -->
				<a
					href="/nodes"
					class="hidden items-center gap-2 rounded-full border px-2.5 py-1 text-xs transition-colors hover:border-[var(--accent-text)] sm:inline-flex"
					style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
					title="Live cluster stream — click to view Edge Nodes"
				>
					<span
						class="h-2 w-2 rounded-full"
						style="background: {sseStore.isStale || !sseStore.connected
							? 'var(--warning-text)'
							: sseStore.data?.health_status === 'healthy'
								? 'var(--success-text)'
								: 'var(--warning-text)'};"
					></span>
					{#if sseStore.data?.node_id}
						<span class="font-mono font-medium" style="color: var(--text-primary);">
							{sseStore.data.node_id}
						</span>
						<span style="color: var(--text-muted);">·</span>
					{/if}
					<span style="color: var(--text-muted);">{sseStore.freshnessLabel}</span>
				</a>
			</div>

			<div class="flex items-center gap-2">
				<!-- Quick Jump (⌘K) -->
				<button
					type="button"
					class="inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs transition-colors hover:bg-[var(--bg-hover)]"
					style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
					aria-label="Quick jump (Command K)"
					onclick={openPalette}
				>
					<Search class="h-3.5 w-3.5" />
					<span class="hidden sm:inline">Jump to…</span>
					<kbd
						class="hidden rounded border px-1 py-0.5 font-mono text-[10px] sm:inline"
						style="border-color: var(--border-strong); background: var(--bg-surface);"
					>
						⌘K
					</kbd>
				</button>

				<!-- Consolidated Account Menu -->
				{#if authStore.user}
					<div bind:this={accountMenuEl} class="relative">
						<button
							type="button"
							class="inline-flex items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors hover:bg-[var(--bg-hover)]"
							style="background: var(--bg-raised); border-color: var(--border); color: var(--text-primary);"
							aria-haspopup="menu"
							aria-expanded={accountMenuOpen}
							onclick={() => (accountMenuOpen = !accountMenuOpen)}
						>
							<User class="h-3.5 w-3.5" style="color: var(--text-muted);" />
							<span class="max-w-[120px] truncate">{authStore.user.username}</span>
							<span
								class="hidden rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase sm:inline"
								style="background: var(--accent-muted); color: var(--accent-text);"
							>
								{authStore.isAdmin ? 'admin' : 'operator'}
							</span>
							<ChevronDown
								class="h-3.5 w-3.5 transition-transform {accountMenuOpen ? 'rotate-180' : ''}"
								style="color: var(--text-muted);"
							/>
						</button>

						{#if accountMenuOpen}
							<div
								role="menu"
								class="absolute right-0 top-full z-50 mt-2 w-64 overflow-hidden rounded-xl border"
								style="background: var(--bg-surface); border-color: var(--border-strong); box-shadow: var(--shadow-lg);"
							>
								<div class="border-b px-3.5 py-3" style="border-color: var(--border);">
									<div class="truncate text-sm font-semibold" style="color: var(--text-primary);">
										{authStore.user.username}
									</div>
									<div class="mt-0.5 text-xs" style="color: var(--text-muted);">
										{operatorScopeLabel}
									</div>
								</div>

								<!-- Theme segmented control -->
								<div class="border-b px-3.5 py-2.5" style="border-color: var(--border);">
									<div
										class="mb-1.5 text-[11px] font-semibold uppercase tracking-wider"
										style="color: var(--text-muted);"
									>
										Appearance
									</div>
									<div
										class="grid grid-cols-3 gap-1 rounded-lg p-1"
										style="background: var(--bg-raised);"
									>
										{#each themeOptions as opt (opt.value)}
											{@const ThemeIcon = opt.icon}
											{@const active = themeStore.preference === opt.value}
											<button
												type="button"
												class="inline-flex items-center justify-center gap-1 rounded-md px-2 py-1 text-xs font-medium transition-colors"
												style={active
													? 'background: var(--bg-surface); color: var(--text-primary); box-shadow: var(--shadow-sm);'
													: 'color: var(--text-muted);'}
												onclick={() => themeStore.set(opt.value)}
											>
												<ThemeIcon class="h-3 w-3" />
												<span>{opt.label}</span>
											</button>
										{/each}
									</div>
								</div>

								<div class="p-1.5">
									<a
										href="/account"
										role="menuitem"
										class="flex w-full items-center gap-2 rounded-[3px] px-2.5 py-2 text-left text-xs font-medium transition-colors hover:bg-[var(--bg-hover)]"
										style="color: var(--text-primary);"
										onclick={() => (accountMenuOpen = false)}
									>
										<ShieldCheck class="h-3.5 w-3.5" style="color: var(--text-muted);" />
										<span>Account Security</span>
									</a>
									<button
										type="button"
										role="menuitem"
										class="flex w-full items-center gap-2 rounded-[3px] px-2.5 py-2 text-left text-xs font-medium transition-colors hover:bg-[var(--danger-bg)]"
										style="color: var(--danger-text);"
										onclick={() => {
											accountMenuOpen = false;
											authStore.logout();
										}}
									>
										<LogOut class="h-3.5 w-3.5" />
										<span>Sign Out</span>
									</button>
								</div>
							</div>
						{/if}
					</div>
				{/if}
			</div>
		</header>

		<main id="main-content" class="flex-1 p-4 lg:p-6">
			<div class="mx-auto w-full max-w-[1440px]">
				{@render children()}
			</div>
		</main>
	</div>
</div>

<!-- Command Palette (⌘K) -->
{#if paletteOpen}
	<div
		class="fixed inset-0 z-[520] flex items-start justify-center p-4 pt-[12vh]"
		style="background: var(--bg-overlay);"
		role="dialog"
		aria-modal="true"
		aria-label="Quick navigation"
		tabindex="-1"
		onclick={(e) => {
			if (e.target === e.currentTarget) paletteOpen = false;
		}}
		onkeydown={(e) => {
			if (e.key === 'Escape') {
				e.stopPropagation();
				paletteOpen = false;
			}
		}}
	>
		<div
			class="w-full max-w-lg overflow-hidden rounded-xl border"
			style="background: var(--bg-surface); border-color: var(--border-strong); box-shadow: var(--shadow-lg);"
		>
			<div class="relative border-b px-3.5 py-2.5" style="border-color: var(--border);">
				<Search
					class="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2"
					style="color: var(--text-muted);"
				/>
				<input
					bind:this={paletteInputEl}
					type="text"
					class="w-full bg-transparent py-1 pl-7 pr-8 text-sm focus:outline-none"
					style="color: var(--text-primary);"
					placeholder="Jump to a page, website, or action…"
					bind:value={paletteQuery}
					onkeydown={onPaletteKeydown}
				/>
				<button
					type="button"
					class="absolute right-3 top-1/2 -translate-y-1/2 rounded p-1 text-xs"
					style="color: var(--text-muted);"
					aria-label="Close quick jump"
					onclick={() => (paletteOpen = false)}
				>
					<X class="h-4 w-4" />
				</button>
			</div>

			<div class="max-h-80 overflow-y-auto p-1.5">
				{#if paletteItems.length === 0}
					<div class="px-4 py-8 text-center text-xs" style="color: var(--text-muted);">
						No matching pages, sites, or actions.
					</div>
				{:else}
					{#each paletteItems as item, idx (`${item.id}-${idx}`)}
						<button
							type="button"
							onmouseenter={() => (paletteIdx = idx)}
							onclick={item.action}
							class="flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2 text-left text-xs transition-colors"
							style="background: {idx === paletteIdx
								? 'var(--bg-hover)'
								: 'transparent'}; color: var(--text-primary);"
						>
							<div class="min-w-0 flex-1">
								<div class="truncate font-medium">{item.label}</div>
								<div class="truncate text-[11px]" style="color: var(--text-muted);">
									{item.description}
								</div>
							</div>
							<span class="flex shrink-0 items-center gap-1.5">
								<span
									class="rounded px-1.5 py-0.5 text-[10px]"
									style="background: var(--bg-raised); color: var(--text-muted);"
								>
									{item.group}
								</span>
								{#if idx === paletteIdx}
									<ArrowRight class="h-3.5 w-3.5" style="color: var(--accent-text);" />
								{/if}
							</span>
						</button>
					{/each}
				{/if}
			</div>
		</div>
	</div>
{/if}

<!-- Self-service password change modal -->
<Modal
	open={showPasswordModal}
	title="Change Password"
	subtitle="Update your account password. Minimum 12 characters."
	size="sm"
	onClose={() => (showPasswordModal = false)}
>
	<form
		id="self-password-form"
		class="space-y-3.5"
		onsubmit={(e) => {
			e.preventDefault();
			submitPasswordChange();
		}}
	>
		{#if pwError}
			<div
				class="rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{pwError}
			</div>
		{/if}
		<div>
			<label class="label" for="pw-current">Current password</label>
			<input
				id="pw-current"
				type="password"
				class="input"
				autocomplete="current-password"
				bind:value={currentPassword}
				required
			/>
		</div>
		<div>
			<label class="label" for="pw-new">New password</label>
			<input
				id="pw-new"
				type="password"
				class="input"
				autocomplete="new-password"
				bind:value={newPassword}
				minlength="12"
				required
			/>
			<p class="field-hint">At least 12 characters.</p>
		</div>
		<div>
			<label class="label" for="pw-confirm">Confirm new password</label>
			<input
				id="pw-confirm"
				type="password"
				class="input"
				autocomplete="new-password"
				bind:value={confirmPassword}
				minlength="12"
				required
			/>
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (showPasswordModal = false)}>
			Cancel
		</button>
		<button type="submit" form="self-password-form" class="btn btn-primary" disabled={pwSaving}>
			{pwSaving ? 'Updating…' : 'Update password'}
		</button>
	{/snippet}
</Modal>
