<script lang="ts">
	import { beforeNavigate } from '$app/navigation';
	import { AlertTriangle } from 'lucide-svelte';

	interface Props {
		dirty: boolean;
		saving?: boolean;
		message?: string;
		onSave?: () => void;
		onReset?: () => void;
	}

	let {
		dirty,
		saving = false,
		message = 'You have unsaved changes.',
		onSave,
		onReset
	}: Props = $props();

	beforeNavigate(({ cancel }) => {
		if (!dirty) return;
		if (!window.confirm('You have unsaved changes. Leave this page and discard them?')) {
			cancel();
		}
	});

	function handleBeforeUnload(e: BeforeUnloadEvent) {
		if (!dirty) return;
		e.preventDefault();
		e.returnValue = '';
	}
</script>

<svelte:window onbeforeunload={handleBeforeUnload} />

{#if dirty && (onSave || onReset)}
	<div
		class="sticky bottom-3 z-30 mt-4 flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 shadow-lg"
		style="background: var(--bg-raised); border-color: var(--warning-text);"
		role="status"
	>
		<div class="flex items-center gap-2 text-sm font-medium" style="color: var(--warning-text);">
			<AlertTriangle class="h-4 w-4 shrink-0" />
			<span>{message}</span>
		</div>
		<div class="flex items-center gap-2">
			{#if onReset}
				<button type="button" class="btn btn-sm btn-secondary" disabled={saving} onclick={onReset}>
					Discard
				</button>
			{/if}
			{#if onSave}
				<button type="button" class="btn btn-sm btn-primary" disabled={saving} onclick={onSave}>
					{saving ? 'Saving…' : 'Save changes'}
				</button>
			{/if}
		</div>
	</div>
{/if}
