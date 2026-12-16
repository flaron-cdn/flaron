<script lang="ts" module>
	export interface SectionTabItem {
		id: string;
		label: string;
		href?: string;
		badge?: string | number;
		disabled?: boolean;
		dividerBefore?: boolean;
	}
</script>

<script lang="ts">
	interface Props {
		tabs: SectionTabItem[];
		activeId: string;
		ariaLabel?: string;
		onSelect?: (id: string) => void;
	}

	let { tabs, activeId, ariaLabel = 'Section navigation', onSelect }: Props = $props();
</script>

<div class="border-b" style="border-color: var(--border);">
	<nav
		class="-mb-px flex items-center gap-1 overflow-x-auto"
		aria-label={ariaLabel}
		role={onSelect && !tabs.some((t) => t.href) ? 'tablist' : undefined}
	>
		{#each tabs as tab (tab.id)}
			{@const active = tab.id === activeId}
			{#if tab.dividerBefore}
				<span
					class="mx-1.5 my-2 h-4 w-px shrink-0"
					style="background: var(--border-strong);"
					aria-hidden="true"
				></span>
			{/if}
			{#if tab.href && !tab.disabled}
				<a
					href={tab.href}
					aria-current={active ? 'page' : undefined}
					class="inline-flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2.5 text-sm font-medium transition-colors"
					style={active
						? 'border-color: var(--accent-text); color: var(--accent-text);'
						: 'border-color: transparent; color: var(--text-muted);'}
				>
					<span>{tab.label}</span>
					{#if tab.badge !== undefined && tab.badge !== ''}
						<span
							class="rounded-full px-1.5 py-0.5 text-[10px] font-semibold"
							style={active
								? 'background: var(--accent-muted); color: var(--accent-text);'
								: 'background: var(--bg-raised); color: var(--text-muted);'}
						>
							{tab.badge}
						</span>
					{/if}
				</a>
			{:else}
				<button
					type="button"
					role="tab"
					aria-selected={active}
					disabled={tab.disabled}
					onclick={() => !tab.disabled && onSelect?.(tab.id)}
					class="inline-flex shrink-0 items-center gap-1.5 border-b-2 px-3 py-2.5 text-sm font-medium transition-colors {tab.disabled
						? 'cursor-not-allowed opacity-45'
						: 'cursor-pointer'}"
					style={active
						? 'border-color: var(--accent-text); color: var(--accent-text);'
						: 'border-color: transparent; color: var(--text-muted);'}
				>
					<span>{tab.label}</span>
					{#if tab.badge !== undefined && tab.badge !== ''}
						<span
							class="rounded-full px-1.5 py-0.5 text-[10px] font-semibold"
							style={active
								? 'background: var(--accent-muted); color: var(--accent-text);'
								: 'background: var(--bg-raised); color: var(--text-muted);'}
						>
							{tab.badge}
						</span>
					{/if}
				</button>
			{/if}
		{/each}
	</nav>
</div>
