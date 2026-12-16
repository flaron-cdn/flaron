<script lang="ts">
	import { goto } from '$app/navigation';
	import { onMount } from 'svelte';
	import { Eye, EyeOff, Lock } from 'lucide-svelte';
	import { authStore } from '$lib/auth.svelte';
	import { themeStore } from '$lib/theme.svelte';
	import { ApiError } from '$lib/api';

	let username = $state('');
	let password = $state('');
	let showPassword = $state(false);
	let submitting = $state(false);
	let error = $state('');

	onMount(async () => {
		themeStore.init();
		const me = await authStore.load();
		if (me) {
			goto('/');
		}
	});

	async function handleSubmit(e: SubmitEvent) {
		e.preventDefault();
		error = '';
		if (!username.trim() || !password) {
			error = 'Please enter both username and password.';
			return;
		}
		submitting = true;
		try {
			await authStore.login(username.trim(), password);
			await goto('/');
		} catch (err) {
			error = err instanceof ApiError ? err.message : 'Invalid username or password.';
		} finally {
			submitting = false;
		}
	}
</script>

<svelte:head>
	<title>Sign in · Flaron</title>
</svelte:head>

<div
	class="flex min-h-screen items-center justify-center p-4"
	style="background: var(--bg-canvas);"
>
	<div class="card w-full max-w-sm p-7">
		<div class="mb-6 flex flex-col items-center text-center">
			<img src="/logo.svg" alt="Flaron" class="mb-3 h-14 w-14" />
			<h1
				class="font-mono text-xl font-bold tracking-widest uppercase"
				style="color: var(--text-primary);"
			>
				FLARON
			</h1>
			<p class="mt-1 text-xs" style="color: var(--text-muted);">
				Edge CDN, Security &amp; DNS Control Plane
			</p>
		</div>

		{#if error}
			<div
				class="mb-4 rounded-lg border px-3 py-2.5 text-xs font-medium"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{error}
			</div>
		{/if}

		<form class="space-y-4" onsubmit={handleSubmit}>
			<div>
				<label class="label" for="login-username">Username</label>
				<input
					id="login-username"
					name="username"
					type="text"
					class="input"
					autocomplete="username"
					autocapitalize="none"
					spellcheck="false"
					required
					bind:value={username}
				/>
			</div>

			<div>
				<label class="label" for="login-password">Password</label>
				<div class="relative">
					<input
						id="login-password"
						name="password"
						type={showPassword ? 'text' : 'password'}
						class="input !pr-10"
						autocomplete="current-password"
						required
						bind:value={password}
					/>
					<button
						type="button"
						class="absolute right-2 top-1/2 -translate-y-1/2 rounded p-1.5"
						style="color: var(--text-muted);"
						aria-label={showPassword ? 'Hide password' : 'Show password'}
						onclick={() => (showPassword = !showPassword)}
					>
						{#if showPassword}
							<EyeOff class="h-4 w-4" />
						{:else}
							<Eye class="h-4 w-4" />
						{/if}
					</button>
				</div>
			</div>

			<button type="submit" class="btn btn-primary w-full" disabled={submitting}>
				<Lock class="h-4 w-4" />
				<span>{submitting ? 'Signing in…' : 'Sign in'}</span>
			</button>
		</form>

		<div
			class="mt-6 border-t pt-4 text-center text-xs"
			style="border-color: var(--border); color: var(--text-muted);"
		>
			Locked out? Reset via CLI:
			<code
				class="mt-1 inline-block rounded px-1.5 py-0.5 font-mono"
				style="background: var(--bg-raised); color: var(--text-secondary);"
			>
				flaron user reset-password
			</code>
		</div>
	</div>
</div>
