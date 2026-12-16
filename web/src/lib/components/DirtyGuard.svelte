<script lang="ts">
	import { beforeNavigate, goto } from '$app/navigation';
	import { AlertTriangle } from 'lucide-svelte';
	import { confirmStore } from '$lib/confirm.svelte';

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

	let bypassNextNav = $state(false);

	beforeNavigate(({ to, cancel }) => {
		if (!dirty || bypassNextNav) {
			bypassNextNav = false;
			return;
		}
		if (!to) return;
		cancel();
		const targetHref = `${to.url.pathname}${to.url.search}${to.url.hash}`;
		confirmStore
			.ask({
				title: 'Discard unsaved changes?',
				message: 'You have unsaved edits on this page. Leave anyway and discard them?',
				confirmLabel: 'Discard & Leave',
				danger: true
			})
			.then((ok) => {
				if (ok) {
					bypassNextNav = true;
					goto(targetHref);
				}
			});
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
