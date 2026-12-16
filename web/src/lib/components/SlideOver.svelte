<script lang="ts">
	import type { Snippet } from 'svelte';
	import { X } from 'lucide-svelte';

	interface Props {
		open: boolean;
		title: string;
		subtitle?: string;
		wide?: boolean;
		onClose: () => void;
		children: Snippet;
		footer?: Snippet;
	}

	let { open, title, subtitle = '', wide = false, onClose, children, footer }: Props = $props();

	let panelEl = $state<HTMLDivElement | null>(null);
	let previousFocus: HTMLElement | null = null;
	const titleId = `drawer-title-${Math.random().toString(36).slice(2, 9)}`;

	$effect(() => {
		if (!open) return;
		previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
		const frame = requestAnimationFrame(() => {
			if (!panelEl) return;
			const focusable = panelEl.querySelector<HTMLElement>(
				'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled])'
			);
			(focusable ?? panelEl).focus();
		});
		return () => {
			cancelAnimationFrame(frame);
			previousFocus?.focus();
		};
	});

	function handleKeydown(e: KeyboardEvent) {
		if (open && e.key === 'Escape') {
			e.preventDefault();
			onClose();
		}
	}
</script>

<svelte:window onkeydown={handleKeydown} />

{#if open}
	<div class="fixed inset-0 z-[480] flex justify-end" style="background: var(--bg-overlay);">
		<button
			type="button"
			class="fixed inset-0 cursor-default"
			aria-label="Close panel"
			tabindex="-1"
			onclick={onClose}
		></button>
		<div
			bind:this={panelEl}
			role="dialog"
			aria-modal="true"
			aria-labelledby={titleId}
			tabindex="-1"
			class="relative z-10 flex h-full w-full flex-col border-l shadow-2xl {wide
				? 'max-w-2xl'
				: 'max-w-lg'}"
			style="background: var(--bg-surface); border-color: var(--border-strong);"
		>
			<div
				class="flex items-start justify-between gap-4 border-b px-5 py-4"
				style="border-color: var(--border);"
			>
				<div>
					<h2 id={titleId} class="text-base font-semibold" style="color: var(--text-primary);">
						{title}
					</h2>
					{#if subtitle}
						<p class="mt-0.5 text-xs" style="color: var(--text-muted);">{subtitle}</p>
					{/if}
				</div>
				<button
					type="button"
					class="btn-ghost rounded-md p-1.5"
					aria-label="Close panel"
					onclick={onClose}
				>
					<X class="h-4 w-4" />
				</button>
			</div>

			<div class="flex-1 overflow-y-auto px-5 py-4">
				{@render children()}
			</div>

			{#if footer}
				<div
					class="flex items-center justify-end gap-2 border-t px-5 py-3.5"
					style="border-color: var(--border); background: var(--bg-raised);"
				>
					{@render footer()}
				</div>
			{/if}
		</div>
	</div>
{/if}
