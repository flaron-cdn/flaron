<script lang="ts">
	import { onDestroy } from 'svelte';
	import {
		AlertTriangle,
		Check,
		Copy,
		Eye,
		EyeOff,
		Info,
		Pencil,
		Plus,
		RefreshCw,
		RotateCw,
		Send,
		ShieldAlert,
		Trash2,
		Webhook
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import { formatRelativeTime } from '$lib/format';
	import {
		Badge,
		DataTable,
		EmptyState,
		FilterableSelect,
		Modal,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, FacetChip, SelectOption } from '$lib/components';
	import {
		unwrapList,
		type HaloRealmDTO,
		type HaloWebhookDeliveryDTO,
		type HaloWebhookDTO,
		type HaloWebhookEvent,
		type HaloWebhookRequest,
		type HaloWebhookSecretResponse
	} from '../haloTypes';

	interface Props {
		realms: HaloRealmDTO[];
		selectedRealmId: string;
		createSignal: number;
		onSelectRealm: (id: string) => void;
	}

	let { realms, selectedRealmId, createSignal, onSelectRealm }: Props = $props();

	type WebhookRow = HaloWebhookDTO & Record<string, unknown>;

	const WEBHOOK_EVENTS: Array<{ id: HaloWebhookEvent; desc: string }> = [
		{ id: 'user.created', desc: 'New user created or registered' },
		{ id: 'user.updated', desc: 'User profile or email updated' },
		{ id: 'user.disabled', desc: 'User account disabled or re-enabled' },
		{ id: 'user.deleted', desc: 'User account permanently deleted' },
		{ id: 'user.roles_changed', desc: 'Roles or groups modified' },
		{ id: 'user.session_revoked', desc: 'Active user sessions revoked' }
	];

	let realm = $derived(realms.find((r) => r.id === selectedRealmId) ?? null);
	let realmOptions = $derived<SelectOption[]>(
		realms.map((r) => ({ value: r.id, label: r.display_name, description: r.id }))
	);

	let loading = $state(false);
	let webhooks = $state<HaloWebhookDTO[]>([]);
	let busyId = $state<string | null>(null);
	let testingId = $state<string | null>(null);
	let copiedKey = $state('');
	let copyTimer: ReturnType<typeof setTimeout> | null = null;

	// Create / Edit modal state
	let modalOpen = $state(false);
	let editingWebhook = $state<HaloWebhookDTO | null>(null);
	let saving = $state(false);
	let formError = $state('');
	let formName = $state('');
	let formUrl = $state('');
	let formEvents = $state<string[]>(WEBHOOK_EVENTS.map((e) => e.id));
	let formEnabled = $state(true);

	// One-time whsec_ secret reveal modal (plaintext cleared on close, realm switch, or unmount)
	let secretModalOpen = $state(false);
	let revealedName = $state('');
	let revealedSecret = $state<string | null>(null);
	let secretVisible = $state(false);

	// Latest inline test feedback banner
	let lastTestBanner = $state<{ name: string; delivery: HaloWebhookDeliveryDTO } | null>(null);

	function lastDeliveryOf(w: HaloWebhookDTO): HaloWebhookDeliveryDTO | null {
		const list = w.recent_deliveries;
		if (!list || list.length === 0) return null;
		return list[0];
	}

	const columns: ColumnDef<WebhookRow>[] = [
		{
			key: 'name',
			label: 'Webhook',
			sortable: true,
			sortValue: (r) => `${r.name || ''} ${r.url || ''}`.toLowerCase()
		},
		{
			key: 'events',
			label: 'Events'
		},
		{
			key: 'last_delivery',
			label: 'Last Delivery',
			hideOnMobile: true
		},
		{
			key: 'status',
			label: 'Status',
			sortable: true,
			sortValue: (r) => (r.enabled ? 1 : 0)
		},
		{
			key: 'actions',
			label: 'Actions',
			align: 'right'
		}
	];

	const facets: FacetChip<WebhookRow>[] = [
		{ id: 'enabled', label: 'Enabled', predicate: (r) => Boolean(r.enabled) },
		{ id: 'disabled', label: 'Disabled', predicate: (r) => !r.enabled },
		{
			id: 'failing',
			label: 'Failing',
			predicate: (r) => {
				const last = lastDeliveryOf(r);
				return Boolean(last && !last.ok);
			}
		}
	];

	let rows = $derived(webhooks as WebhookRow[]);

	let lastCreateSignal = 0;
	$effect(() => {
		if (createSignal > lastCreateSignal) {
			lastCreateSignal = createSignal;
			if (selectedRealmId) openCreate();
		}
	});

	let loadSeq = 0;
	async function loadWebhooks(realmId: string) {
		if (!realmId) {
			webhooks = [];
			return;
		}
		const seq = ++loadSeq;
		loading = true;
		try {
			const res = await api.get<unknown>(`/api/v1/halo/realms/${enc(realmId)}/webhooks`);
			if (seq !== loadSeq) return;
			webhooks = unwrapList<HaloWebhookDTO>(res, 'webhooks');
		} catch (err) {
			if (seq !== loadSeq) return;
			webhooks = [];
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to load webhooks');
		} finally {
			if (seq === loadSeq) loading = false;
		}
	}

	let prevRealmId = '';
	$effect(() => {
		const rid = selectedRealmId;
		if (rid !== prevRealmId) {
			prevRealmId = rid;
			clearSecretModal();
			lastTestBanner = null;
			loadWebhooks(rid);
		}
	});

	function clearSecretModal() {
		secretModalOpen = false;
		revealedSecret = null;
		revealedName = '';
		secretVisible = false;
	}

	onDestroy(() => {
		clearSecretModal();
		if (copyTimer) clearTimeout(copyTimer);
	});

	async function copyValue(text: string, key: string, label = 'Copied to clipboard.') {
		try {
			await navigator.clipboard.writeText(text);
			copiedKey = key;
			if (copyTimer) clearTimeout(copyTimer);
			copyTimer = setTimeout(() => {
				if (copiedKey === key) copiedKey = '';
			}, 1500);
			toastStore.success(label);
		} catch {
			toastStore.error('Failed to copy to clipboard.');
		}
	}

	function showSecretIfPresent(res: HaloWebhookSecretResponse | null | undefined, fallbackName: string) {
		const secret = res?.secret?.trim();
		if (!secret) return;
		revealedName = res?.name || fallbackName;
		revealedSecret = secret;
		secretVisible = false;
		secretModalOpen = true;
	}

	function openCreate() {
		editingWebhook = null;
		formError = '';
		formName = '';
		formUrl = '';
		formEvents = WEBHOOK_EVENTS.map((e) => e.id);
		formEnabled = true;
		modalOpen = true;
	}

	function openEdit(w: HaloWebhookDTO) {
		editingWebhook = w;
		formError = '';
		formName = w.name || '';
		formUrl = w.url || '';
		formEvents = [...(w.events ?? [])];
		formEnabled = Boolean(w.enabled);
		modalOpen = true;
	}

	function toggleEvent(ev: string) {
		if (formEvents.includes(ev)) {
			formEvents = formEvents.filter((e) => e !== ev);
		} else {
			formEvents = [...formEvents, ev];
		}
	}

	async function handleSave(e: SubmitEvent) {
		e.preventDefault();
		if (!selectedRealmId) return;
		formError = '';

		const cleanName = formName.trim();
		const cleanUrl = formUrl.trim();
		if (!cleanName) {
			formError = 'Webhook name is required.';
			return;
		}
		if (!cleanUrl || !cleanUrl.startsWith('https://')) {
			formError = 'Endpoint URL must use https://.';
			return;
		}
		if (formEvents.length === 0) {
			formError = 'Select at least one lifecycle event.';
			return;
		}

		const payload: HaloWebhookRequest = {
			name: cleanName,
			url: cleanUrl,
			events: [...formEvents],
			enabled: formEnabled
		};

		saving = true;
		try {
			if (editingWebhook) {
				await api.put<HaloWebhookDTO>(
					`/api/v1/halo/realms/${enc(selectedRealmId)}/webhooks/${enc(editingWebhook.id)}`,
					payload
				);
				toastStore.success(`Updated webhook "${cleanName}".`);
				modalOpen = false;
				await loadWebhooks(selectedRealmId);
			} else {
				const res = await api.post<HaloWebhookSecretResponse>(
					`/api/v1/halo/realms/${enc(selectedRealmId)}/webhooks`,
					payload
				);
				toastStore.success(`Created webhook "${cleanName}".`);
				modalOpen = false;
				await loadWebhooks(selectedRealmId);
				showSecretIfPresent(res, cleanName);
			}
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to save webhook';
		} finally {
			saving = false;
		}
	}

	async function handleSendTest(w: HaloWebhookDTO) {
		if (!selectedRealmId) return;
		testingId = w.id;
		try {
			const delivery = await api.post<HaloWebhookDeliveryDTO>(
				`/api/v1/halo/realms/${enc(selectedRealmId)}/webhooks/${enc(w.id)}/test`,
				{}
			);
			lastTestBanner = { name: w.name, delivery };
			if (delivery?.ok) {
				toastStore.success(
					`Test delivered to "${w.name}" (${delivery.status_code} · ${delivery.duration_ms}ms).`
				);
			} else {
				toastStore.error(
					`Test failed for "${w.name}": ${delivery?.error || `HTTP ${delivery?.status_code || 0}`}.`
				);
			}
			await loadWebhooks(selectedRealmId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to send test webhook');
		} finally {
			testingId = null;
		}
	}

	async function handleRotateSecret(w: HaloWebhookDTO) {
		if (!selectedRealmId) return;
		const ok = await confirmStore.ask({
			title: `Rotate Secret for "${w.name}"?`,
			message:
				'Replaces the HMAC signing secret immediately. Receivers verifying X-Halo-Signature must be updated with the new secret.',
			confirmLabel: 'Rotate Secret',
			danger: true
		});
		if (!ok) return;

		busyId = w.id;
		try {
			const res = await api.post<HaloWebhookSecretResponse>(
				`/api/v1/halo/realms/${enc(selectedRealmId)}/webhooks/${enc(w.id)}/rotate-secret`,
				{}
			);
			toastStore.success(`Rotated secret for "${w.name}".`);
			await loadWebhooks(selectedRealmId);
			showSecretIfPresent(res, w.name);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to rotate webhook secret');
		} finally {
			busyId = null;
		}
	}

	async function handleDelete(w: HaloWebhookDTO) {
		if (!selectedRealmId) return;
		const ok = await confirmStore.ask({
			title: `Delete Webhook "${w.name}"?`,
			message: `Stops delivering lifecycle events to "${w.url}". This cannot be undone.`,
			confirmLabel: 'Delete Webhook',
			danger: true
		});
		if (!ok) return;

		busyId = w.id;
		try {
			await api.del(`/api/v1/halo/realms/${enc(selectedRealmId)}/webhooks/${enc(w.id)}`);
			toastStore.success(`Deleted webhook "${w.name}".`);
			if (lastTestBanner?.name === w.name) lastTestBanner = null;
			await loadWebhooks(selectedRealmId);
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete webhook');
		} finally {
			busyId = null;
		}
	}
</script>

{#if realms.length === 0}
	<div class="card rounded-[5px]! p-6">
		<EmptyState
			title="Create a realm first"
			description="Lifecycle webhooks belong to a Halo identity realm. Create a realm to subscribe external services to user events."
		>
			{#snippet icon()}
				<Webhook class="h-6 w-6" />
			{/snippet}
		</EmptyState>
	</div>
{:else}
	<div class="space-y-4">
		<!-- Toolbar -->
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div class="w-64 max-w-full">
				<FilterableSelect
					size="sm"
					ariaLabel="Select realm"
					value={selectedRealmId}
					options={realmOptions}
					onchange={(v) => onSelectRealm(v)}
				/>
			</div>
			<button
				type="button"
				class="btn btn-sm btn-secondary rounded-[3px]!"
				disabled={loading}
				onclick={() => loadWebhooks(selectedRealmId)}
			>
				<RefreshCw class="h-3.5 w-3.5 {loading ? 'animate-spin' : ''}" />
				Refresh
			</button>
		</div>

		{#if lastTestBanner}
			{@const d = lastTestBanner.delivery}
			<div
				class="flex flex-wrap items-center justify-between gap-2 rounded-[5px] border px-3 py-2 text-xs"
				style={d.ok
					? 'background: var(--success-bg); border-color: var(--success-text); color: var(--success-text);'
					: 'background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);'}
				role="status"
			>
				<span>
					<strong>Test delivery ({lastTestBanner.name}):</strong>
					{d.ok ? `${d.status_code} OK` : d.error || `Failed (${d.status_code})`}
					· {d.duration_ms}ms
				</span>
				<button
					type="button"
					class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-0.5! text-xs"
					aria-label="Dismiss test delivery result"
					onclick={() => (lastTestBanner = null)}
				>
					Dismiss
				</button>
			</div>
		{/if}

		<!-- Webhooks Table -->
		<DataTable
			{rows}
			{columns}
			{facets}
			rowKey={(r) => r.id}
			searchText={(r) => `${r.name} ${r.url} ${(r.events ?? []).join(' ')}`}
			searchPlaceholder="Search webhooks by name, URL, or event…"
			defaultSort="name"
			{loading}
			emptyTitle="No webhooks in this realm"
			emptyDescription="Send HMAC-signed HTTPS callbacks when users are created, updated, disabled, deleted, or have roles or sessions changed."
		>
			{#snippet emptyAction()}
				<button type="button" class="btn btn-primary rounded-[3px]!" onclick={openCreate}>
					<Plus class="h-4 w-4" />
					Add Webhook
				</button>
			{/snippet}

			{#snippet rowSnippet(row)}
				{@const events = row.events ?? []}
				{@const visibleEvents = events.slice(0, 3)}
				{@const extraCount = Math.max(0, events.length - 3)}
				{@const last = lastDeliveryOf(row)}
				<td class="px-4 py-3">
					<div class="font-medium" style="color: var(--text-primary);">{row.name}</div>
					<div
						class="mt-0.5 max-w-xs truncate font-mono text-xs"
						style="color: var(--text-muted);"
						title={row.url}
					>
						{row.url}
					</div>
				</td>
				<td class="px-4 py-3">
					<div class="flex flex-wrap gap-1">
						{#each visibleEvents as ev (ev)}
							<Badge variant="neutral" mono>{ev}</Badge>
						{/each}
						{#if extraCount > 0}
							<span
								class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 font-mono text-[11px] font-medium"
								style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
								title={events.join(', ')}
							>
								+{extraCount}
							</span>
						{/if}
					</div>
				</td>
				<td class="hidden px-4 py-3 md:table-cell">
					{#if !last}
						<Badge variant="neutral">Never</Badge>
					{:else if last.ok}
						<div class="flex flex-col gap-0.5">
							<Badge variant="success">{last.status_code || 200} OK</Badge>
							<span class="text-[11px]" style="color: var(--text-muted);">
								{formatRelativeTime(last.timestamp_unix)} · {last.duration_ms}ms
							</span>
						</div>
					{:else}
						<div class="flex flex-col gap-0.5" title={last.error || ''}>
							<Badge variant="danger">Failed ({last.status_code || 'err'})</Badge>
							<span class="text-[11px]" style="color: var(--text-muted);">
								{formatRelativeTime(last.timestamp_unix)}
							</span>
						</div>
					{/if}
				</td>
				<td class="px-4 py-3">
					{#if row.enabled}
						<Badge variant="success" dot>Enabled</Badge>
					{:else}
						<Badge variant="neutral" dot>Disabled</Badge>
					{/if}
				</td>
				<td class="px-4 py-3 text-right">
					<div class="inline-flex items-center justify-end gap-1">
						<button
							type="button"
							class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
							disabled={testingId === row.id}
							title="Send test event"
							aria-label="Send test event to {row.name}"
							onclick={() => handleSendTest(row)}
						>
							<Send class="h-3.5 w-3.5 {testingId === row.id ? 'animate-pulse' : ''}" />
						</button>
						<button
							type="button"
							class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
							title="Edit webhook"
							aria-label="Edit {row.name}"
							onclick={() => openEdit(row)}
						>
							<Pencil class="h-3.5 w-3.5" />
						</button>
						<button
							type="button"
							class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
							disabled={busyId === row.id}
							title="Rotate signing secret"
							aria-label="Rotate secret for {row.name}"
							onclick={() => handleRotateSecret(row)}
						>
							<RotateCw class="h-3.5 w-3.5" />
						</button>
						<button
							type="button"
							class="btn btn-sm btn-danger-ghost rounded-[3px]! px-2! py-1! text-xs"
							disabled={busyId === row.id}
							title="Delete webhook"
							aria-label="Delete {row.name}"
							onclick={() => handleDelete(row)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</div>
				</td>
			{/snippet}
		</DataTable>
	</div>
{/if}

<!-- Create / Edit Webhook Modal -->
<Modal
	open={modalOpen}
	title={editingWebhook ? `Edit Webhook · ${editingWebhook.name}` : 'Add Lifecycle Webhook'}
	subtitle={editingWebhook
		? `Update endpoint URL and subscribed events in realm "${realm?.display_name || selectedRealmId}".`
		: `Subscribe an HTTPS endpoint to user lifecycle events in "${realm?.display_name || selectedRealmId}".`}
	size="md"
	onClose={() => (modalOpen = false)}
>
	<form id="halo-webhook-form" class="space-y-4" onsubmit={handleSave}>
		{#if formError}
			<div
				class="flex items-start gap-2 rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				<ShieldAlert class="mt-0.5 h-3.5 w-3.5 shrink-0" />
				<span>{formError}</span>
			</div>
		{/if}

		<div>
			<label class="label" for="wh-name">Name</label>
			<input
				id="wh-name"
				class="input rounded-[3px]!"
				placeholder="Provisioning Sync"
				required
				bind:value={formName}
			/>
		</div>

		<div>
			<label class="label" for="wh-url">Endpoint URL</label>
			<input
				id="wh-url"
				type="url"
				class="input rounded-[3px]! font-mono text-xs"
				placeholder="https://hooks.example.com/halo"
				required
				bind:value={formUrl}
			/>
			<p class="field-hint">Public HTTPS URL, SSRF-guarded at connect time.</p>
		</div>

		<div class="space-y-2">
			<div class="flex flex-wrap items-center justify-between gap-2">
				<span class="label mb-0!">Subscribed Events</span>
				<div class="flex items-center gap-2 text-xs">
					<button
						type="button"
						class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-0.5! text-xs"
						onclick={() => (formEvents = WEBHOOK_EVENTS.map((ev) => ev.id))}
					>
						Select all
					</button>
					<button
						type="button"
						class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-0.5! text-xs"
						onclick={() => (formEvents = [])}
					>
						Clear
					</button>
				</div>
			</div>
			<div
				class="grid grid-cols-1 gap-2 rounded-[5px] border p-3 sm:grid-cols-2"
				style="background: var(--bg-raised); border-color: var(--border);"
			>
				{#each WEBHOOK_EVENTS as ev (ev.id)}
					<label class="flex cursor-pointer items-start gap-2 text-xs">
						<input
							type="checkbox"
							class="mt-0.5"
							checked={formEvents.includes(ev.id)}
							onchange={() => toggleEvent(ev.id)}
						/>
						<span class="min-w-0">
							<span class="block font-mono font-medium" style="color: var(--text-primary);">
								{ev.id}
							</span>
							<span class="block text-[11px]" style="color: var(--text-muted);">
								{ev.desc}
							</span>
						</span>
					</label>
				{/each}
			</div>
		</div>

		<div class="rounded-[5px] border p-3" style="border-color: var(--border);">
			<ToggleSwitch
				id="wh-enabled"
				compact
				label="Enabled"
				description="Deliver matching lifecycle events to this endpoint."
				bind:checked={formEnabled}
			/>
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary rounded-[3px]!" onclick={() => (modalOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="halo-webhook-form" class="btn btn-primary rounded-[3px]!" disabled={saving}>
			<Webhook class="h-4 w-4" />
			{saving ? 'Saving…' : editingWebhook ? 'Save Webhook' : 'Create Webhook'}
		</button>
	{/snippet}
</Modal>

<!-- One-Time whsec_ Secret Reveal Modal -->
<Modal
	open={secretModalOpen && Boolean(revealedSecret)}
	title="Copy Webhook Signing Secret"
	subtitle={revealedName
		? `HMAC signing secret for "${revealedName}".`
		: 'Generated webhook signing secret.'}
	size="md"
	onClose={clearSecretModal}
>
	<div class="space-y-4">
		<div
			class="flex items-start gap-2 rounded-[5px] border px-3 py-2.5 text-xs"
			style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
			role="alert"
		>
			<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
			<span>
				This signing secret is shown <strong>only once</strong>. Copy it now before closing this dialog.
			</span>
		</div>

		<div>
			<label class="label" for="reveal-wh-secret">Signing Secret</label>
			<div class="flex items-center gap-2">
				<input
					id="reveal-wh-secret"
					type={secretVisible ? 'text' : 'password'}
					class="input rounded-[3px]! font-mono text-xs"
					readonly
					value={revealedSecret ?? ''}
				/>
				<button
					type="button"
					class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs shrink-0"
					aria-label={secretVisible ? 'Hide signing secret' : 'Show signing secret'}
					onclick={() => (secretVisible = !secretVisible)}
				>
					{#if secretVisible}
						<EyeOff class="h-4 w-4" />
					{:else}
						<Eye class="h-4 w-4" />
					{/if}
				</button>
				<button
					type="button"
					class="btn btn-sm btn-primary rounded-[3px]! shrink-0"
					aria-label="Copy signing secret"
					onclick={() =>
						revealedSecret &&
						copyValue(revealedSecret, 'reveal-wh-secret', 'Copied signing secret.')}
				>
					{#if copiedKey === 'reveal-wh-secret'}
						<Check class="h-3.5 w-3.5" />
						Copied
					{:else}
						<Copy class="h-3.5 w-3.5" />
						Copy
					{/if}
				</button>
			</div>
		</div>

		<div
			class="flex items-start gap-2 rounded-[5px] border px-3 py-2.5 text-xs"
			style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
			role="note"
		>
			<Info class="mt-0.5 h-3.5 w-3.5 shrink-0" style="color: var(--accent-text);" />
			<span>
				Verify <code class="font-mono">X-Halo-Signature: sha256=&lt;hex&gt;</code> using
				<code class="font-mono">HMAC-SHA256(secret, "&lt;X-Halo-Timestamp&gt;.&lt;raw-body&gt;")</code>
				alongside <code class="font-mono">X-Halo-Event</code> and
				<code class="font-mono">X-Halo-Delivery</code>.
			</span>
		</div>
	</div>

	{#snippet footer()}
		<button type="button" class="btn btn-primary rounded-[3px]!" onclick={clearSecretModal}>
			I have copied this secret
		</button>
	{/snippet}
</Modal>
