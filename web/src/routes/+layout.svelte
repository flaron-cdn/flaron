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
			if (!authStore.isAuthenticated && !isLoginRoute) {
				goto('/login');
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
{:else if authStore.isAuthenticated}
	<AppShell>
		{@render children()}
	</AppShell>
{/if}

<ConfirmDialog />
<ToastContainer />
