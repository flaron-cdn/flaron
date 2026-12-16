<script lang="ts">
	import type { Snippet } from 'svelte';

	interface Props {
		variant?: 'neutral' | 'primary' | 'success' | 'warning' | 'danger';
		dot?: boolean;
		mono?: boolean;
		children: Snippet;
	}

	let { variant = 'neutral', dot = false, mono = false, children }: Props = $props();

	const styles: Record<NonNullable<Props['variant']>, string> = {
		neutral: 'background: var(--bg-raised); color: var(--text-secondary); border-color: var(--border-strong);',
		primary: 'background: var(--accent-muted); color: var(--accent-text); border-color: transparent;',
		success: 'background: var(--success-bg); color: var(--success-text); border-color: transparent;',
		warning: 'background: var(--warning-bg); color: var(--warning-text); border-color: transparent;',
		danger: 'background: var(--danger-bg); color: var(--danger-text); border-color: transparent;'
	};
</script>

<span
	class="inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium leading-tight {mono
		? 'font-mono'
		: ''}"
	style={styles[variant]}
>
	{#if dot}
		<span class="h-1.5 w-1.5 rounded-full bg-current"></span>
	{/if}
	{@render children()}
</span>
