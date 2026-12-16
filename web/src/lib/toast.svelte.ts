export type ToastVariant = 'success' | 'error' | 'warning' | 'info';

export interface ToastItem {
	id: number;
	variant: ToastVariant;
	message: string;
	actionLabel?: string;
	onAction?: () => void;
	timeoutMs: number;
}

const MAX_TOASTS = 5;

class ToastStore {
	items = $state<ToastItem[]>([]);
	private nextId = 0;
	private timers = new Map<number, ReturnType<typeof setTimeout>>();

	add(variant: ToastVariant, message: string, opts?: { timeoutMs?: number; actionLabel?: string; onAction?: () => void }) {
		const id = ++this.nextId;
		const timeoutMs = opts?.timeoutMs ?? (variant === 'error' ? 7000 : 4000);
		const item: ToastItem = {
			id,
			variant,
			message,
			actionLabel: opts?.actionLabel,
			onAction: opts?.onAction,
			timeoutMs
		};

		this.items = [...this.items.slice(-(MAX_TOASTS - 1)), item];

		if (timeoutMs > 0) {
			const timer = setTimeout(() => this.dismiss(id), timeoutMs);
			this.timers.set(id, timer);
		}
		return id;
	}

	success(message: string) {
		return this.add('success', message);
	}

	error(message: string) {
		return this.add('error', message);
	}

	warning(message: string) {
		return this.add('warning', message);
	}

	info(message: string) {
		return this.add('info', message);
	}

	runAction(id: number) {
		const item = this.items.find((t) => t.id === id);
		if (item?.onAction) {
			try {
				item.onAction();
			} catch (err) {
				console.error('Toast action failed:', err);
			}
		}
		this.dismiss(id);
	}

	dismiss(id: number) {
		const timer = this.timers.get(id);
		if (timer) {
			clearTimeout(timer);
			this.timers.delete(id);
		}
		this.items = this.items.filter((t) => t.id !== id);
	}
}

export const toastStore = new ToastStore();
