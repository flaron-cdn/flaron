<script lang="ts">
	import { confirmStore } from '$lib/confirm.svelte';
	import Modal from './Modal.svelte';

	let typed = $state('');

	$effect(() => {
		if (!confirmStore.open) {
			typed = '';
		}
	});

	let canAccept = $derived(
		!confirmStore.requireText || typed.trim() === confirmStore.requireText.trim()
	);
</script>

<Modal
	open={confirmStore.open}
	title={confirmStore.title}
	size="sm"
	onClose={() => confirmStore.cancel()}
>
	<p class="text-sm leading-relaxed" style="color: var(--text-secondary);">
		{confirmStore.message}
	</p>

	{#if confirmStore.requireText}
		<div class="mt-4">
			<label class="label" for="confirm-require-input">
				Type <code class="font-mono font-semibold">{confirmStore.requireText}</code> to confirm
			</label>
			<input
				id="confirm-require-input"
				type="text"
				class="input font-mono"
				bind:value={typed}
				placeholder={confirmStore.requireText}
				autocomplete="off"
			/>
		</div>
	{/if}

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => confirmStore.cancel()}>
			{confirmStore.cancelLabel}
		</button>
		<button
			type="button"
			class="btn {confirmStore.danger ? 'btn-danger' : 'btn-primary'}"
			disabled={!canAccept}
			onclick={() => confirmStore.accept()}
		>
			{confirmStore.confirmLabel}
		</button>
	{/snippet}
</Modal>
