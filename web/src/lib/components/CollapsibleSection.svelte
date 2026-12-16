<script lang="ts">
	import type { Snippet } from 'svelte';
	import { ChevronRight } from 'lucide-svelte';

	interface Props {
		title: string;
		subtitle?: string;
		summary?: string;
		summaryTone?: 'neutral' | 'primary' | 'success' | 'warning' | 'danger';
		open?: boolean;
		disabled?: boolean;
		actions?: Snippet;
		children: Snippet;
	}

	let {
		title,
		subtitle = '',
		summary = '',
		summaryTone = 'neutral',
		open = $bindable(false),
		disabled = false,
		actions,
		children
	}: Props = $props();

	const summaryStyles: Record<NonNullable<Props['summaryTone']>, string> = {
		neutral: 'background: var(--bg-raised); color: var(--text-secondary); border-color: var(--border);',
		primary: 'background: var(--accent-muted); color: var(--accent-text); border-color: transparent;',
		success: 'background: var(--success-bg); color: var(--success-text); border-color: transparent;',
		warning: 'background: var(--warning-bg); color: var(--warning-text); border-color: transparent;',
		danger: 'background: var(--danger-bg); color: var(--danger-text); border-color: transparent;'
	};
</script>

<div class="card overflow-hidden {disabled ? 'opacity-65' : ''}">
	<div
		class="flex flex-wrap items-center justify-between gap-3 px-4 py-3 transition-colors {open
			? 'border-b'
			: ''}"
		style="border-color: var(--border);"
	>
		<button
			type="button"
			class="flex min-w-0 flex-1 items-center gap-2.5 text-left"
			aria-expanded={open}
			onclick={() => (open = !open)}
		>
			<ChevronRight
				class="h-4 w-4 shrink-0 transition-transform duration-150 {open ? 'rotate-90' : ''}"
				style="color: var(--text-muted);"
			/>
			<div class="min-w-0 flex-1">
				<div class="flex flex-wrap items-center gap-2">
					<span class="text-sm font-semibold" style="color: var(--text-primary);">{title}</span>
					{#if summary}
						<span
							class="inline-flex items-center rounded-full border px-2 py-0.5 text-[11px] font-medium"
							style={summaryStyles[summaryTone]}
						>
							{summary}
						</span>
					{/if}
				</div>
				{#if subtitle}
					<p class="mt-0.5 text-xs" style="color: var(--text-muted);">{subtitle}</p>
				{/if}
			</div>
		</button>

		{#if actions}
			<div class="flex shrink-0 items-center gap-2">
				{@render actions()}
			</div>
		{/if}
	</div>

	{#if open}
		<div class="card-body">
			{@render children()}
		</div>
	{/if}
</div>
