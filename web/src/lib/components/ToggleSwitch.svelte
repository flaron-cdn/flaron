<script lang="ts">
	interface Props {
		checked?: boolean;
		label: string;
		description?: string;
		disabled?: boolean;
		id?: string;
		tone?: 'accent' | 'success' | 'danger';
		compact?: boolean;
		ariaLabel?: string;
		onchange?: (checked: boolean) => void;
	}

	let {
		checked = $bindable(false),
		label,
		description = '',
		disabled = false,
		id,
		tone = 'accent',
		compact = false,
		ariaLabel = '',
		onchange
	}: Props = $props();

	const activeTrackColor: Record<NonNullable<Props['tone']>, string> = {
		accent: 'var(--accent)',
		success: 'var(--success)',
		danger: 'var(--danger)'
	};

	function toggle() {
		if (disabled) return;
		checked = !checked;
		onchange?.(checked);
	}
</script>

<div class="flex items-start justify-between gap-3 {disabled ? 'opacity-60' : ''}">
	<button
		type="button"
		{id}
		role="switch"
		aria-checked={checked}
		aria-label={ariaLabel || undefined}
		{disabled}
		onclick={toggle}
		class="group flex min-w-0 flex-1 items-start gap-3 text-left {disabled
			? 'cursor-not-allowed'
			: 'cursor-pointer'}"
	>
		<span
			class="relative mt-0.5 inline-flex shrink-0 items-center rounded-full border transition-colors duration-150 {compact
				? 'h-5 w-9'
				: 'h-6 w-11'}"
			style="background: {checked ? activeTrackColor[tone] : 'var(--bg-raised)'}; border-color: {checked
				? activeTrackColor[tone]
				: 'var(--border-strong)'};"
		>
			<span
				class="inline-block rounded-full bg-white shadow-sm transition-transform duration-150 {compact
					? 'h-3.5 w-3.5'
					: 'h-4 w-4'}"
				style="transform: translateX({checked
					? compact
						? '18px'
						: '22px'
					: '3px'});"
			></span>
		</span>
		<span class="min-w-0 flex-1">
			<span class="block text-sm font-medium leading-snug" style="color: var(--text-primary);">
				{label}
			</span>
			{#if description}
				<span class="mt-0.5 block text-xs leading-relaxed" style="color: var(--text-muted);">
					{description}
				</span>
			{/if}
		</span>
	</button>
</div>
