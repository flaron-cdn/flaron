<script lang="ts">
	import type { Snippet } from 'svelte';
	import { page } from '$app/stores';
	import {
		LayoutDashboard,
		BarChart3,
		ShieldAlert,
		Globe,
		Server,
		ShieldCheck,
		Lock,
		Network,
		Compass,
		Waypoints,
		Zap,
		Code2,
		Cloud,
		KeyRound,
		Database,
		Cpu,
		Settings,
		Users,
		ScrollText,
		Menu,
		X,
		Sun,
		Moon,
		Monitor,
		LogOut,
		PanelLeftClose,
		PanelLeftOpen,
		Key
	} from 'lucide-svelte';
	import { authStore } from '$lib/auth.svelte';
	import { themeStore } from '$lib/theme.svelte';
	import { sseStore } from '$lib/sse.svelte';
	import { api, ApiError } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import Modal from './Modal.svelte';

	interface Props {
		children: Snippet;
	}

	let { children }: Props = $props();

	let collapsed = $state(false);
	let mobileOpen = $state(false);
	let showPasswordModal = $state(false);
	let currentPassword = $state('');
	let newPassword = $state('');
	let confirmPassword = $state('');
	let pwError = $state('');
	let pwSaving = $state(false);

	interface NavItem {
		label: string;
		href: string;
		icon: typeof LayoutDashboard;
		adminOnly?: boolean;
		exact?: boolean;
	}

	interface NavGroup {
		label: string;
		items: NavItem[];
	}

	const navGroups: NavGroup[] = [
		{
			label: 'Overview',
			items: [
				{ label: 'Dashboard', href: '/', icon: LayoutDashboard, exact: true },
				{ label: 'Analytics', href: '/analytics', icon: BarChart3 },
				{ label: 'Security & Bots', href: '/security', icon: ShieldAlert }
			]
		},
		{
			label: 'Traffic & CDN',
			items: [
				{ label: 'Proxy Domains', href: '/domains', icon: Globe },
				{ label: 'Origins', href: '/origins', icon: Server },
				{ label: 'Certificates', href: '/certs', icon: Lock },
				{ label: 'Global WAF', href: '/waf', icon: ShieldCheck, adminOnly: true }
			]
		},
		{
			label: 'DNS',
			items: [
				{ label: 'DNS Zones', href: '/dns', icon: Network },
				{ label: 'Nameservers', href: '/nameservers', icon: Waypoints },
				{ label: 'Geo-Routing', href: '/georouting', icon: Compass, adminOnly: true }
			]
		},
		{
			label: 'Edge Compute',
			items: [
				{ label: 'Aurora Rules & Maps', href: '/auroras', icon: Zap },
				{ label: 'Flares / WASM', href: '/flares', icon: Code2 }
			]
		},
		{
			label: 'Storage & Static',
			items: [
				{ label: 'Nebula Static Sites', href: '/nebula', icon: Cloud, exact: true },
				{ label: 'Deploy Keys', href: '/nebula/keys', icon: KeyRound },
				{ label: 'Quasar Buckets', href: '/quasar', icon: Database }
			]
		},
		{
			label: 'Cluster & Admin',
			items: [
				{ label: 'Edge Nodes & Peers', href: '/nodes', icon: Cpu },
				{ label: 'Settings', href: '/settings', icon: Settings, adminOnly: true },
				{ label: 'Users & API Keys', href: '/users', icon: Users, adminOnly: true },
				{ label: 'Audit Log', href: '/audit', icon: ScrollText, adminOnly: true }
			]
		}
	];

	function isActive(pathname: string, item: NavItem): boolean {
		if (item.exact) return pathname === item.href;
		if (item.href === '/') return pathname === '/';
		return pathname === item.href || pathname.startsWith(item.href + '/');
	}

	let visibleGroups = $derived(
		navGroups
			.map((g) => ({
				...g,
				items: g.items.filter((i) => !i.adminOnly || authStore.isAdmin)
			}))
			.filter((g) => g.items.length > 0)
	);

	async function submitPasswordChange() {
		pwError = '';
		if (!currentPassword || !newPassword) {
			pwError = 'Both current and new password are required.';
			return;
		}
		if (newPassword.length < 8) {
			pwError = 'New password must be at least 8 characters.';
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
</script>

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
									class="flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors"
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
			<div class="flex items-center gap-3">
				<button
					type="button"
					class="btn-ghost rounded-md p-1.5 lg:hidden"
					aria-label="Open navigation menu"
					aria-expanded={mobileOpen}
					onclick={() => (mobileOpen = !mobileOpen)}
				>
					<Menu class="h-5 w-5" />
				</button>

				<!-- Live Cluster SSE Status Pill -->
				<div
					class="hidden items-center gap-2 rounded-full border px-2.5 py-1 text-xs sm:inline-flex"
					style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
					title="Live cluster stream"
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
				</div>
			</div>

			<div class="flex items-center gap-2">
				<!-- Theme Switcher (Dark / Light / System) -->
				<button
					type="button"
					class="btn btn-sm btn-ghost"
					aria-label="Switch color theme (current: {themeStore.preference})"
					title="Theme: {themeStore.preference} (click to switch)"
					onclick={() => themeStore.cycle()}
				>
					{#if themeStore.preference === 'dark'}
						<Moon class="h-4 w-4" />
					{:else if themeStore.preference === 'light'}
						<Sun class="h-4 w-4" />
					{:else}
						<Monitor class="h-4 w-4" />
					{/if}
					<span class="hidden text-xs capitalize sm:inline">{themeStore.preference}</span>
				</button>

				<!-- User info & actions -->
				{#if authStore.user}
					<div
						class="hidden items-center gap-2 rounded-lg border px-2.5 py-1 text-xs md:flex"
						style="background: var(--bg-raised); border-color: var(--border);"
					>
						<span class="font-medium" style="color: var(--text-primary);">
							{authStore.user.username}
						</span>
						<span
							class="rounded px-1.5 py-0.5 text-[10px] font-semibold uppercase"
							style="background: var(--accent-muted); color: var(--accent-text);"
						>
							{authStore.isAdmin ? 'admin' : 'operator'}
						</span>
					</div>

					<button
						type="button"
						class="btn btn-sm btn-ghost"
						title="Change password"
						aria-label="Change password"
						onclick={() => (showPasswordModal = true)}
					>
						<Key class="h-4 w-4" />
					</button>

					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => authStore.logout()}
					>
						<LogOut class="h-3.5 w-3.5" />
						<span class="hidden sm:inline">Sign out</span>
					</button>
				{/if}
			</div>
		</header>

		<main id="main-content" class="flex-1 p-4 lg:p-6">
			{@render children()}
		</main>
	</div>
</div>

<!-- Self-service password change modal -->
<Modal
	open={showPasswordModal}
	title="Change Password"
	subtitle="Update your admin account password."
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
				minlength="8"
				required
			/>
		</div>
		<div>
			<label class="label" for="pw-confirm">Confirm new password</label>
			<input
				id="pw-confirm"
				type="password"
				class="input"
				autocomplete="new-password"
				bind:value={confirmPassword}
				minlength="8"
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
