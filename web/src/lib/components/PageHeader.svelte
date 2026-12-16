<script lang="ts" module>
	export interface BreadcrumbItem {
		label: string;
		href?: string;
	}
</script>

<script lang="ts">
	import type { Snippet } from 'svelte';
	import { ChevronRight } from 'lucide-svelte';

	interface Props {
		title: string;
		subtitle?: string;
		backHref?: string;
		backLabel?: string;
		breadcrumbs?: BreadcrumbItem[];
		monoTitle?: boolean;
		badges?: Snippet;
		actions?: Snippet;
	}

	let {
		title,
		subtitle = '',
		backHref = '',
		backLabel = 'Back',
		breadcrumbs = [],
		monoTitle = false,
		badges,
		actions
	}: Props = $props();

	let resolvedCrumbs = $derived<BreadcrumbItem[]>(
		breadcrumbs.length > 0
			? breadcrumbs
			: backHref
				? [{ label: backLabel, href: backHref }, { label: title }]
				: []
	);
</script>

<div class="flex flex-wrap items-start justify-between gap-3">
	<div class="min-w-0 flex-1">
		{#if resolvedCrumbs.length > 0}
			<nav class="mb-1 flex flex-wrap items-center gap-1 text-xs" aria-label="Breadcrumb">
				{#each resolvedCrumbs as crumb, i (`${crumb.label}-${i}`)}
					{#if i > 0}
						<ChevronRight class="h-3 w-3 shrink-0" style="color: var(--text-muted);" />
					{/if}
					{#if crumb.href && i < resolvedCrumbs.length - 1}
						<a
							href={crumb.href}
							class="font-medium transition-colors hover:underline"
							style="color: var(--text-muted);"
						>
							{crumb.label}
						</a>
					{:else}
						<span class="truncate font-medium" style="color: var(--text-secondary);">
							{crumb.label}
						</span>
					{/if}
				{/each}
			</nav>
		{/if}

		<div class="flex flex-wrap items-center gap-2.5">
			<h1
				class="text-xl font-semibold tracking-tight {monoTitle ? 'font-mono' : ''}"
				style="color: var(--text-primary);"
			>
				{title}
			</h1>
			{#if badges}
				<div class="flex flex-wrap items-center gap-1.5">
					{@render badges()}
				</div>
			{/if}
		</div>

		{#if subtitle}
			<p class="mt-0.5 text-xs leading-relaxed" style="color: var(--text-muted);">
				{subtitle}
			</p>
		{/if}
	</div>

	{#if actions}
		<div class="flex shrink-0 flex-wrap items-center gap-2">
			{@render actions()}
		</div>
	{/if}
</div>
