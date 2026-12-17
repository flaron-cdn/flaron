<script lang="ts">
	import { CheckCircle2, AlertCircle, AlertTriangle, Info, X } from 'lucide-svelte';
	import { toastStore, type ToastVariant } from '$lib/toast.svelte';

	const accentStyles: Record<ToastVariant, string> = {
		success: 'border-l-4 border-l-green-500',
		error: 'border-l-4 border-l-red-500',
		warning: 'border-l-4 border-l-amber-500',
		info: 'border-l-4 border-l-blue-500'
	};
</script>

<div
	class="pointer-events-none fixed bottom-4 left-1/2 z-[600] flex w-full max-w-md -translate-x-1/2 flex-col gap-2 px-4"
	role="region"
	aria-label="Notifications"
	aria-live="polite"
	aria-atomic="false"
>
	{#each toastStore.items as item (item.id)}
		<div
			class="pointer-events-auto flex items-start gap-2.5 rounded-lg border px-3.5 py-3 shadow-lg {accentStyles[item.variant]}"
			style="background: var(--bg-surface); border-color: var(--border-strong); color: var(--text-primary);"
			role={item.variant === 'error' ? 'alert' : 'status'}
		>
			<span class="mt-0.5 shrink-0">
				{#if item.variant === 'success'}
					<CheckCircle2 class="h-4 w-4" style="color: var(--success-text);" />
				{:else if item.variant === 'error'}
					<AlertCircle class="h-4 w-4" style="color: var(--danger-text);" />
				{:else if item.variant === 'warning'}
					<AlertTriangle class="h-4 w-4" style="color: var(--warning-text);" />
				{:else}
					<Info class="h-4 w-4" style="color: var(--accent-text);" />
				{/if}
			</span>
			<div class="min-w-0 flex-1 text-sm leading-snug">{item.message}</div>
			{#if item.actionLabel}
				<button
					type="button"
					class="btn btn-sm btn-secondary shrink-0"
					onclick={() => toastStore.runAction(item.id)}
				>
					{item.actionLabel}
				</button>
			{/if}
			<button
				type="button"
				class="btn-ghost rounded p-1"
				aria-label="Dismiss notification"
				onclick={() => toastStore.dismiss(item.id)}
			>
				<X class="h-3.5 w-3.5" />
			</button>
		</div>
	{/each}
</div>
