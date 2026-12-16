export interface ConfirmOptions {
	title: string;
	message: string;
	confirmLabel?: string;
	cancelLabel?: string;
	danger?: boolean;
	requireText?: string;
}

class ConfirmStore {
	open = $state(false);
	title = $state('Confirm');
	message = $state('Are you sure?');
	confirmLabel = $state('Confirm');
	cancelLabel = $state('Cancel');
	danger = $state(false);
	requireText = $state('');
	private resolver: ((value: boolean) => void) | null = null;

	ask(opts: ConfirmOptions): Promise<boolean> {
		this.title = opts.title;
		this.message = opts.message;
		this.confirmLabel = opts.confirmLabel ?? 'Confirm';
		this.cancelLabel = opts.cancelLabel ?? 'Cancel';
		this.danger = opts.danger ?? false;
		this.requireText = opts.requireText ?? '';
		this.open = true;
		return new Promise<boolean>((resolve) => {
			this.resolver = resolve;
		});
	}

	accept() {
		this.open = false;
		this.resolver?.(true);
		this.resolver = null;
	}

	cancel() {
		this.open = false;
		this.resolver?.(false);
		this.resolver = null;
	}
}

export const confirmStore = new ConfirmStore();
