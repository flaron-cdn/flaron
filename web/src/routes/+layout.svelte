<script lang="ts">
	import '../app.css';
	import type { Snippet } from 'svelte';
	import { onMount } from 'svelte';
	import { goto } from '$app/navigation';
	import { page } from '$app/stores';
	import { themeStore } from '$lib/theme.svelte';
	import { authStore } from '$lib/auth.svelte';
	import { sseStore } from '$lib/sse.svelte';
	import AppShell from '$lib/components/AppShell.svelte';
	import ConfirmDialog from '$lib/components/ConfirmDialog.svelte';
	import ToastContainer from '$lib/components/ToastContainer.svelte';

	interface Props {
		children: Snippet;
	}

	let { children }: Props = $props();

	let isLoginRoute = $derived($page.url.pathname === '/login');

	onMount(() => {
		themeStore.init();
		authStore.load();
	});

	$effect(() => {
		if (authStore.checked) {
			if (authStore.unauthenticated && !isLoginRoute) {
				goto('/login');
			} else if (
				authStore.isAuthenticated &&
				authStore.mfaEnrollRequired &&
				!isLoginRoute &&
				$page.url.pathname !== '/account'
			) {
				goto('/account');
			} else if (authStore.isAuthenticated && !isLoginRoute) {
				sseStore.connect();
				return () => sseStore.disconnect();
			}
		}
	});
</script>

{#if isLoginRoute}
	{@render children()}
{:else if !authStore.checked || authStore.loading}
	<div class="flex min-h-screen items-center justify-center" style="background: var(--bg-canvas);">
		<div class="flex flex-col items-center gap-3">
			<img src="/logo.svg" alt="Flaron" class="h-10 w-10 animate-pulse" />
			<span class="text-xs font-medium" style="color: var(--text-muted);">Loading Flaron Admin…</span>
		</div>
	</div>
{:else if authStore.loadError && !authStore.isAuthenticated}
	<div class="flex min-h-screen items-center justify-center p-4" style="background: var(--bg-canvas);">
		<div class="card w-full max-w-md space-y-4 rounded-[5px]! p-6 text-center">
			<img src="/logo.svg" alt="Flaron" class="mx-auto h-10 w-10" />
			<h1 class="text-base font-semibold" style="color: var(--text-primary);">
				Session Check Interrupted
			</h1>
			<p class="text-xs leading-relaxed" style="color: var(--text-muted);">
				{authStore.loadError}
			</p>
			<div class="flex items-center justify-center gap-2">
				<button type="button" class="btn btn-sm btn-primary rounded-[3px]!" onclick={() => authStore.load(true)}>
					Retry
				</button>
				<a href="/login" class="btn btn-sm btn-secondary rounded-[3px]!">Sign in</a>
			</div>
		</div>
	</div>
{:else if authStore.isAuthenticated}
	<AppShell>
		{@render children()}
	</AppShell>
{/if}

<ConfirmDialog />
<ToastContainer />
