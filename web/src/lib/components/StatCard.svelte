<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		label: string;
		value: string | number;
		sub?: string;
		mono?: boolean;
		tone?: 'default' | 'success' | 'warning' | 'danger' | 'primary';
		icon?: Snippet;
	}

	let { label, value, sub = '', mono = false, tone = 'default', icon }: Props = $props();

	const valueColor: Record<NonNullable<Props['tone']>, string> = {
		default: 'var(--text-primary)',
		success: 'var(--success-text)',
		warning: 'var(--warning-text)',
		danger: 'var(--danger-text)',
		primary: 'var(--accent-text)'
	};
</script>

<div class="card p-4">
	<div class="flex items-start justify-between gap-2">
		<span class="text-xs font-medium uppercase tracking-wider" style="color: var(--text-muted);">
			{label}
		</span>
		{#if icon}
			<span style="color: var(--text-muted);">{@render icon()}</span>
		{/if}
	</div>
	<div
		class="mt-1.5 text-2xl font-bold tracking-tight {mono ? 'font-mono' : ''}"
		style="color: {valueColor[tone]};"
	>
		{value}
	</div>
	{#if sub}
		<div class="mt-1 text-xs" style="color: var(--text-muted);">{sub}</div>
	{/if}
</div>
