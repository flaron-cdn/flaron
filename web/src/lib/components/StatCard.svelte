<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		label: string;
		value: string | number;
		sub?: string;
		mono?: boolean;
		tone?: 'default' | 'success' | 'warning' | 'danger' | 'primary';
		href?: string;
		icon?: Snippet;
	}

	let {
		label,
		value,
		sub = '',
		mono = false,
		tone = 'default',
		href = '',
		icon
	}: Props = $props();

	const valueColor: Record<NonNullable<Props['tone']>, string> = {
		default: 'var(--text-primary)',
		success: 'var(--success-text)',
		warning: 'var(--warning-text)',
		danger: 'var(--danger-text)',
		primary: 'var(--accent-text)'
	};
</script>

{#if href}
	<a
		{href}
		class="card block p-4 transition-colors hover:border-[var(--accent-text)] hover:bg-[var(--bg-raised)]"
	>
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
	</a>
{:else}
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
{/if}
