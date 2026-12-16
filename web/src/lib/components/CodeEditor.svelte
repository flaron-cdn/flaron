<script lang="ts">
	import { formatBytes } from '$lib/format';

	interface Props {
		id: string;
		label?: string;
		value: string;
		placeholder?: string;
		rows?: number;
		maxBytes?: number;
		language?: string;
		readonly?: boolean;
		hint?: string;
	}

	let {
		id,
		label = '',
		value = $bindable(''),
		placeholder = '',
		rows = 8,
		maxBytes = 0,
		language = '',
		readonly = false,
		hint = ''
	}: Props = $props();

	let lineCount = $derived(Math.max(1, (value || '').split('\n').length));
	let byteSize = $derived(new TextEncoder().encode(value || '').length);
	let overLimit = $derived(maxBytes > 0 && byteSize > maxBytes);

	function handleKeydown(e: KeyboardEvent) {
		if (e.key === 'Tab' && !readonly) {
			e.preventDefault();
			const target = e.currentTarget as HTMLTextAreaElement;
			const start = target.selectionStart;
			const end = target.selectionEnd;
			value = value.slice(0, start) + '  ' + value.slice(end);
			requestAnimationFrame(() => {
				target.selectionStart = target.selectionEnd = start + 2;
			});
		}
	}
</script>

<div>
	{#if label}
		<div class="mb-1 flex items-center justify-between gap-2">
			<label class="label !mb-0" for={id}>{label}</label>
			<div class="flex items-center gap-2 text-xs" style="color: var(--text-muted);">
				{#if language}
					<span class="rounded px-1.5 py-0.5 font-mono uppercase" style="background: var(--bg-raised);">
						{language}
					</span>
				{/if}
				<span class="font-mono" style={overLimit ? 'color: var(--danger-text); font-weight: 600;' : ''}>
					{lineCount}L · {formatBytes(byteSize)}{maxBytes > 0 ? ` / ${formatBytes(maxBytes)}` : ''}
				</span>
			</div>
		</div>
	{/if}

	<div
		class="flex overflow-hidden rounded-lg border {overLimit ? 'input-error' : ''}"
		style="background: var(--bg-inset); border-color: {overLimit
			? 'var(--danger-text)'
			: 'var(--border-strong)'};"
	>
		<div
			aria-hidden="true"
			class="select-none border-r px-2.5 py-2 text-right font-mono text-xs leading-5"
			style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted); min-width: 2.5rem;"
		>
			{#each Array.from({ length: Math.max(rows, lineCount) }, (_, i) => i + 1) as n}
				<div>{n}</div>
			{/each}
		</div>
		<textarea
			{id}
			bind:value
			{rows}
			{placeholder}
			{readonly}
			spellcheck="false"
			autocapitalize="off"
			onkeydown={handleKeydown}
			class="w-full resize-y bg-transparent px-3 py-2 font-mono text-xs leading-5 focus:outline-none"
			style="color: var(--text-primary);"
		></textarea>
	</div>

	{#if overLimit}
		<p class="field-error">Exceeds maximum allowed size of {formatBytes(maxBytes)}.</p>
	{:else if hint}
		<p class="field-hint">{hint}</p>
	{/if}
</div>
