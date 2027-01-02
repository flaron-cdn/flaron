<script lang="ts">
	interface Props {
		password: string;
		username?: string;
		minLength?: number;
	}

	let { password, username = '', minLength = 12 }: Props = $props();

	const COMMON_SNIPPETS = [
		'password',
		'123456',
		'qwerty',
		'admin',
		'letmein',
		'welcome',
		'flaron',
		'changeme'
	];

	let evaluation = $derived.by(() => {
		const pw = password ?? '';
		const hints: string[] = [];
		if (!pw) {
			return { score: 0, label: '', hints, color: 'var(--border-strong)' };
		}

		const lower = pw.toLowerCase();
		const hasLower = /[a-z]/.test(pw);
		const hasUpper = /[A-Z]/.test(pw);
		const hasDigit = /\d/.test(pw);
		const hasSymbol = /[^a-zA-Z0-9]/.test(pw);
		const classes = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;
		const uniqueChars = new Set(pw).size;
		const containsUser =
			username.trim().length >= 3 && lower.includes(username.trim().toLowerCase());
		const hasCommon = COMMON_SNIPPETS.some((w) => lower.includes(w));
		const hasRepeat = /(.)\1{3,}/.test(pw);
		const hasSeq = /(0123|1234|2345|3456|4567|5678|6789|abcd|bcde|cdef|qwerty)/i.test(pw);

		let points = 0;
		if (pw.length >= minLength) points += 1;
		if (pw.length >= 16) points += 1;
		if (classes >= 3 || (pw.length >= 16 && uniqueChars >= 8)) points += 1;
		if ((classes >= 4 && pw.length >= 14) || pw.length >= 20) points += 1;

		if (containsUser) points = Math.min(points, 1);
		if (hasCommon || hasRepeat || hasSeq) points = Math.max(0, points - 1);
		if (pw.length < minLength) points = Math.min(points, 1);

		if (pw.length < minLength) {
			hints.push(`At least ${minLength} characters`);
		}
		if (containsUser) {
			hints.push('Avoid including your username');
		}
		if (hasCommon || hasSeq || hasRepeat) {
			hints.push('Avoid common words, sequences, or repeated characters');
		}
		if (hints.length === 0 && points < 3) {
			hints.push('Add more length or mix characters and words');
		}

		// Map 0..4 into 1..4 visible segments
		const segments = Math.max(1, Math.min(4, points));
		if (points <= 1) {
			return { score: segments, label: 'Weak', hints, color: 'var(--danger)' };
		}
		if (points === 2) {
			return { score: segments, label: 'Fair', hints, color: 'var(--warning)' };
		}
		if (points === 3) {
			return { score: segments, label: 'Good', hints, color: 'var(--accent)' };
		}
		return { score: 4, label: 'Strong', hints, color: 'var(--success)' };
	});
</script>

{#if password}
	<div class="mt-2 space-y-1.5" aria-live="polite">
		<div class="flex items-center gap-1.5">
			<div class="grid flex-1 grid-cols-4 gap-1" role="presentation">
				{#each [1, 2, 3, 4] as seg (seg)}
					<div
						class="h-1.5 rounded-[3px] transition-colors duration-150"
						style="background: {seg <= evaluation.score ? evaluation.color : 'var(--bg-raised)'};"
					></div>
				{/each}
			</div>
			<span
				class="w-12 text-right text-[11px] font-semibold"
				style="color: {evaluation.color === 'var(--border-strong)' ? 'var(--text-muted)' : evaluation.color};"
			>
				{evaluation.label}
			</span>
		</div>
		{#if evaluation.hints.length > 0}
			<p class="text-[11px]" style="color: var(--text-muted);">
				{evaluation.hints.join(' · ')}
			</p>
		{/if}
	</div>
{/if}
