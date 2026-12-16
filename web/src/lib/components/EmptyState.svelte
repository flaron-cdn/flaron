<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		title: string;
		description?: string;
		icon?: Snippet;
		action?: Snippet;
	}

	let { title, description = '', icon, action }: Props = $props();
</script>

<div class="flex flex-col items-center justify-center px-6 py-12 text-center">
	{#if icon}
		<div
			class="mb-3 flex h-12 w-12 items-center justify-center rounded-xl border"
			style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
		>
			{@render icon()}
		</div>
	{/if}
	<h3 class="text-sm font-semibold" style="color: var(--text-primary);">{title}</h3>
	{#if description}
		<p class="mt-1 max-w-md text-xs leading-relaxed" style="color: var(--text-muted);">
			{description}
		</p>
	{/if}
	{#if action}
		<div class="mt-4">
			{@render action()}
		</div>
	{/if}
</div>
