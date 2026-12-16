import { browser } from '$app/environment';
import type { ClusterSSEPayload } from './types';

class ClusterSSEStore {
	data = $state<ClusterSSEPayload | null>(null);
	connected = $state(false);
	lastUpdateMs = $state<number>(0);
	nowMs = $state<number>(Date.now());

	private es: EventSource | null = null;
	private retryTimer: ReturnType<typeof setTimeout> | null = null;
	private tickTimer: ReturnType<typeof setInterval> | null = null;
	private retryDelayMs = 1500;
	private refCount = 0;

	get secondsAgo(): number {
		if (!this.lastUpdateMs) return 0;
		return Math.max(0, Math.floor((this.nowMs - this.lastUpdateMs) / 1000));
	}

	get isStale(): boolean {
		return this.lastUpdateMs > 0 && this.secondsAgo > 20;
	}

	get freshnessLabel(): string {
		if (!this.lastUpdateMs) return this.connected ? 'Connecting…' : 'Offline';
		const s = this.secondsAgo;
		if (s < 8) return 'Live';
		if (s < 60) return `Updated ${s}s ago`;
		return `Stale (${Math.floor(s / 60)}m ago)`;
	}

	connect() {
		if (!browser) return;
		this.refCount++;
		if (this.es) return;

		if (!this.tickTimer) {
			this.tickTimer = setInterval(() => {
				this.nowMs = Date.now();
			}, 1000);
		}
		this.openStream();
	}

	disconnect() {
		this.refCount = Math.max(0, this.refCount - 1);
		if (this.refCount > 0) return;
		this.teardown();
	}

	private openStream() {
		if (!browser) return;
		if (this.retryTimer) {
			clearTimeout(this.retryTimer);
			this.retryTimer = null;
		}
		if (this.es) {
			this.es.close();
			this.es = null;
		}

		const es = new EventSource('/sse/cluster');
		this.es = es;

		es.onopen = () => {
			this.connected = true;
			this.retryDelayMs = 1500;
		};

		const handlePayload = (raw: string) => {
			try {
				const parsed = JSON.parse(raw) as ClusterSSEPayload;
				if (Array.isArray(parsed.nodes)) {
					parsed.nodes = [...parsed.nodes].sort((a, b) => a.id.localeCompare(b.id));
				}
				this.data = parsed;
				this.lastUpdateMs = Date.now();
				this.nowMs = this.lastUpdateMs;
				this.connected = true;
			} catch {
				// ignore malformed frame
			}
		};

		es.addEventListener('cluster', (ev) => {
			handlePayload((ev as MessageEvent).data);
		});
		es.onmessage = (ev) => {
			handlePayload(ev.data);
		};

		es.onerror = () => {
			this.connected = false;
			es.close();
			if (this.es === es) this.es = null;
			if (this.refCount > 0) {
				const delay = this.retryDelayMs;
				this.retryDelayMs = Math.min(30_000, Math.round(this.retryDelayMs * 1.8));
				this.retryTimer = setTimeout(() => this.openStream(), delay);
			}
		};
	}

	private teardown() {
		if (this.retryTimer) {
			clearTimeout(this.retryTimer);
			this.retryTimer = null;
		}
		if (this.tickTimer) {
			clearInterval(this.tickTimer);
			this.tickTimer = null;
		}
		if (this.es) {
			this.es.close();
			this.es = null;
		}
		this.connected = false;
	}
}

export const sseStore = new ClusterSSEStore();
