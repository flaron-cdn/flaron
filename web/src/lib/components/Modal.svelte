<script lang="ts">
	import type { Snippet } from 'svelte';
	import { X } from 'lucide-svelte';

	interface Props {
		open: boolean;
		title: string;
		subtitle?: string;
		size?: 'sm' | 'md' | 'lg' | 'xl';
		onClose: () => void;
		children: Snippet;
		footer?: Snippet;
	}

	let { open, title, subtitle = '', size = 'md', onClose, children, footer }: Props = $props();

	let dialogEl = $state<HTMLDivElement | null>(null);
	let previousFocus: HTMLElement | null = null;
	const titleId = `modal-title-${Math.random().toString(36).slice(2, 9)}`;

	const maxWidths: Record<NonNullable<Props['size']>, string> = {
		sm: 'max-w-md',
		md: 'max-w-lg',
		lg: 'max-w-2xl',
		xl: 'max-w-4xl'
	};

	$effect(() => {
		if (!open) return;
		previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
		const frame = requestAnimationFrame(() => {
			if (!dialogEl) return;
			const focusable = dialogEl.querySelector<HTMLElement>(
				'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
			);
			(focusable ?? dialogEl).focus();
		});
		return () => {
			cancelAnimationFrame(frame);
			previousFocus?.focus();
		};
	});

	function handleKeydown(e: KeyboardEvent) {
		if (!open) return;
		if (e.key === 'Escape') {
			e.preventDefault();
			onClose();
			return;
		}
		if (e.key === 'Tab' && dialogEl) {
			const nodes = Array.from(
				dialogEl.querySelectorAll<HTMLElement>(
					'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
				)
			);
			if (nodes.length === 0) return;
			const first = nodes[0];
			const last = nodes[nodes.length - 1];
			if (e.shiftKey && document.activeElement === first) {
				e.preventDefault();
				last.focus();
			} else if (!e.shiftKey && document.activeElement === last) {
				e.preventDefault();
				first.focus();
			}
		}
	}
</script>

<svelte:window onkeydown={handleKeydown} />

{#if open}
	<div
		class="fixed inset-0 z-[500] flex items-center justify-center p-4"
		style="background: var(--bg-overlay);"
	>
		<button
			type="button"
			class="fixed inset-0 cursor-default"
			aria-label="Close dialog"
			tabindex="-1"
			onclick={onClose}
		></button>
		<div
			bind:this={dialogEl}
			role="dialog"
			aria-modal="true"
			aria-labelledby={titleId}
			tabindex="-1"
			class="relative z-10 flex max-h-[90vh] w-full flex-col overflow-hidden rounded-xl border shadow-2xl {maxWidths[size]}"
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
					aria-label="Close dialog"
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
