export type ThemePreference = 'system' | 'dark' | 'light';
export type ResolvedTheme = 'dark' | 'light';

const STORAGE_KEY = 'flaron_theme_pref';

// Deterministic WCAG-friendly node accent palette (zero hardcoded node names)
const NODE_PALETTE = [
	'#38bdf8', // sky
	'#4ade80', // green
	'#a78bfa', // violet
	'#fb923c', // orange
	'#2dd4bf', // teal
	'#f472b6', // pink
	'#facc15', // yellow
	'#60a5fa', // blue
	'#c084fc', // purple
	'#34d399'  // emerald
];

export function nodeColor(nodeId: string): string {
	let hash = 2166136261;
	for (let i = 0; i < nodeId.length; i++) {
		hash ^= nodeId.charCodeAt(i);
		hash = Math.imul(hash, 16777619);
	}
	return NODE_PALETTE[Math.abs(hash) % NODE_PALETTE.length];
}

function getSystemTheme(): ResolvedTheme {
	if (typeof window === 'undefined' || !window.matchMedia) return 'dark';
	return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
}

class ThemeStore {
	preference = $state<ThemePreference>('system');
	resolved = $state<ResolvedTheme>('dark');
	private initialized = false;

	init() {
		if (this.initialized || typeof window === 'undefined') return;
		this.initialized = true;
		try {
			const saved = localStorage.getItem(STORAGE_KEY) as ThemePreference | null;
			if (saved === 'dark' || saved === 'light' || saved === 'system') {
				this.preference = saved;
			}
		} catch {
			// ignore storage errors
		}
		this.apply();

		if (window.matchMedia) {
			const mq = window.matchMedia('(prefers-color-scheme: light)');
			mq.addEventListener('change', () => {
				if (this.preference === 'system') this.apply();
			});
		}
	}

	set(pref: ThemePreference) {
		this.preference = pref;
		try {
			localStorage.setItem(STORAGE_KEY, pref);
		} catch {
			// ignore
		}
		this.apply();
	}

	cycle() {
		const order: ThemePreference[] = ['dark', 'light', 'system'];
		const next = order[(order.indexOf(this.preference) + 1) % order.length];
		this.set(next);
	}

	private apply() {
		this.resolved = this.preference === 'system' ? getSystemTheme() : this.preference;
		if (typeof document !== 'undefined') {
			document.documentElement.setAttribute('data-theme', this.resolved);
		}
	}
}

export const themeStore = new ThemeStore();
