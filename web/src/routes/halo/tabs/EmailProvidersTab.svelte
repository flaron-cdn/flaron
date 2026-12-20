<script lang="ts">
	import {
		Plus,
		Pencil,
		Trash2,
		Send,
		Mail,
		Eye,
		EyeOff,
		CheckCircle2,
		AlertTriangle
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import {
		Badge,
		CodeEditor,
		EmptyState,
		Modal,
		SlideOver
	} from '$lib/components';
	import type {
		HaloEmailProviderDTO,
		HaloEmailProviderRequest,
		HaloEmailProviderType,
		HaloEmailTestResponse
	} from '../haloTypes';

	interface Props {
		providers: HaloEmailProviderDTO[];
		loading: boolean;
		createSignal: number;
		onRefresh: () => Promise<void>;
	}

	let { providers, loading, createSignal, onRefresh }: Props = $props();

	interface HeaderRow {
		_id: number;
		key: string;
		value: string;
	}

	const PROVIDER_TYPES: Array<{ value: HaloEmailProviderType; label: string }> = [
		{ value: 'ses', label: 'AWS SES v2' },
		{ value: 'mailgun', label: 'Mailgun' },
		{ value: 'resend', label: 'Resend' },
		{ value: 'custom', label: 'Custom HTTP' }
	];

	const DEFAULT_CUSTOM_BODY = `{
  "to": {{json .To}},
  "from": {{json .From}},
  "subject": {{json .Subject}},
  "html": {{json .HTML}},
  "text": {{json .Text}}
}`;

	let slideOpen = $state(false);
	let editingProvider = $state<HaloEmailProviderDTO | null>(null);
	let saving = $state(false);
	let busyId = $state<string | null>(null);
	let formError = $state('');

	let formId = $state('');
	let formName = $state('');
	let formType = $state<HaloEmailProviderType>('resend');
	let formFromAddress = $state('');
	let formFromName = $state('');
	let formReplyTo = $state('');

	// Write-only secrets (wiped on close/save)
	let formApiKey = $state('');
	let formShowApiKey = $state(false);
	let formAwsAccessKeyId = $state('');
	let formAwsSecret = $state('');
	let formShowAwsSecret = $state(false);
	let formAwsRegion = $state('us-east-1');
	let formMailgunDomain = $state('');
	let formMailgunBaseUrl = $state('https://api.mailgun.net');
	let formCustomUrl = $state('');
	let nextHeaderId = 1;
	let formCustomHeaders = $state<HeaderRow[]>([]);
	let formCustomBody = $state(DEFAULT_CUSTOM_BODY);

	// Send Test Email Modal
	let testTarget = $state<HaloEmailProviderDTO | null>(null);
	let testTo = $state('');
	let testSending = $state(false);
	let testResult = $state<HaloEmailTestResponse | null>(null);
	let testError = $state('');

	let lastCreateSignal = 0;
	$effect(() => {
		if (createSignal > lastCreateSignal) {
			lastCreateSignal = createSignal;
			openCreate();
		}
	});

	function clearSecrets() {
		formApiKey = '';
		formShowApiKey = false;
		formAwsSecret = '';
		formShowAwsSecret = false;
	}

	function closeSlide() {
		slideOpen = false;
		editingProvider = null;
		formError = '';
		clearSecrets();
	}

	function openCreate() {
		editingProvider = null;
		formError = '';
		formId = '';
		formName = '';
		formType = 'resend';
		formFromAddress = '';
		formFromName = '';
		formReplyTo = '';
		clearSecrets();
		formAwsAccessKeyId = '';
		formAwsRegion = 'us-east-1';
		formMailgunDomain = '';
		formMailgunBaseUrl = 'https://api.mailgun.net';
		formCustomUrl = '';
		formCustomHeaders = [];
		formCustomBody = DEFAULT_CUSTOM_BODY;
		slideOpen = true;
	}

	function openEdit(p: HaloEmailProviderDTO) {
		editingProvider = p;
		formError = '';
		formId = p.id;
		formName = p.name;
		formType = (p.provider_type as HaloEmailProviderType) || 'resend';
		formFromAddress = p.from_address || '';
		formFromName = p.from_name || '';
		formReplyTo = p.reply_to || '';
		clearSecrets();
		formAwsAccessKeyId = p.aws_access_key_id || '';
		formAwsRegion = p.aws_region || 'us-east-1';
		formMailgunDomain = p.mailgun_domain || '';
		formMailgunBaseUrl = p.mailgun_base_url || 'https://api.mailgun.net';
		formCustomUrl = p.custom_url || '';
		formCustomHeaders = Object.entries(p.custom_headers ?? {}).map(([key, value]) => ({
			_id: nextHeaderId++,
			key,
			value
		}));
		formCustomBody = p.custom_body_template || DEFAULT_CUSTOM_BODY;
		slideOpen = true;
	}

	function addHeaderRow() {
		formCustomHeaders = [...formCustomHeaders, { _id: nextHeaderId++, key: '', value: '' }];
	}

	function removeHeaderRow(id: number) {
		formCustomHeaders = formCustomHeaders.filter((h) => h._id !== id);
	}

	function providerLabel(t: string): string {
		if (t === 'ses') return 'AWS SES v2';
		if (t === 'mailgun') return 'Mailgun';
		if (t === 'resend') return 'Resend';
		return 'Custom HTTP';
	}

	async function handleSave(e: SubmitEvent) {
		e.preventDefault();
		formError = '';

		const cleanId = formId.trim().toLowerCase();
		if (!editingProvider && (!cleanId || !/^[a-z0-9][a-z0-9._-]{0,62}$/.test(cleanId))) {
			formError = 'Provider ID must be a lowercase slug (e.g. primary-email).';
			return;
		}
		if (!formName.trim() || !formFromAddress.trim()) {
			formError = 'Name and From Address are required.';
			return;
		}

		const payload: HaloEmailProviderRequest = {
			name: formName.trim(),
			provider_type: formType,
			from_address: formFromAddress.trim(),
			from_name: formFromName.trim(),
			reply_to: formReplyTo.trim()
		};
		if (!editingProvider) payload.id = cleanId;

		if (formType === 'ses') {
			payload.aws_region = formAwsRegion.trim();
			payload.aws_access_key_id = formAwsAccessKeyId.trim();
			if (formAwsSecret.trim()) payload.aws_secret_access_key = formAwsSecret.trim();
		} else if (formType === 'mailgun') {
			payload.mailgun_domain = formMailgunDomain.trim();
			payload.mailgun_base_url = formMailgunBaseUrl.trim() || 'https://api.mailgun.net';
			if (formApiKey.trim()) payload.api_key = formApiKey.trim();
		} else if (formType === 'resend') {
			if (formApiKey.trim()) payload.api_key = formApiKey.trim();
		} else {
			payload.custom_url = formCustomUrl.trim();
			payload.custom_body_template = formCustomBody;
			const hdrs: Record<string, string> = {};
			for (const h of formCustomHeaders) {
				if (h.key.trim() && h.value.trim()) hdrs[h.key.trim()] = h.value.trim();
			}
			payload.custom_headers = hdrs;
		}

		saving = true;
		try {
			if (editingProvider) {
				await api.put(`/api/v1/halo/email-providers/${enc(editingProvider.id)}`, payload);
				toastStore.success(`Updated email provider "${payload.name}".`);
			} else {
				await api.post('/api/v1/halo/email-providers', payload);
				toastStore.success(`Created email provider "${payload.name}".`);
			}
			closeSlide();
			await onRefresh();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to save email provider';
		} finally {
			saving = false;
		}
	}

	async function handleDelete(p: HaloEmailProviderDTO) {
		const ok = await confirmStore.ask({
			title: `Delete Email Provider "${p.name}"?`,
			message: 'Realms using this provider will stop sending verification, reset, and magic link emails.',
			confirmLabel: 'Delete Provider',
			danger: true
		});
		if (!ok) return;

		busyId = p.id;
		try {
			await api.del(`/api/v1/halo/email-providers/${enc(p.id)}`);
			toastStore.success(`Deleted email provider "${p.name}".`);
			await onRefresh();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete email provider');
		} finally {
			busyId = null;
		}
	}

	function openTestModal(p: HaloEmailProviderDTO) {
		testTarget = p;
		testTo = '';
		testResult = null;
		testError = '';
	}

	async function handleSendTest(e: SubmitEvent) {
		e.preventDefault();
		if (!testTarget || !testTo.trim()) return;
		testSending = true;
		testResult = null;
		testError = '';
		try {
			const res = await api.post<HaloEmailTestResponse>(
				`/api/v1/halo/email-providers/${enc(testTarget.id)}/test`,
				{ to: testTo.trim() }
			);
			testResult = res;
			toastStore.success(`Test email sent via ${testTarget.name}.`);
		} catch (err) {
			testError = err instanceof ApiError ? err.message : 'Failed to send test email';
		} finally {
			testSending = false;
		}
	}
</script>

{#if loading && providers.length === 0}
	<div class="grid grid-cols-1 gap-4 md:grid-cols-2">
		{#each [1, 2] as _}
			<div class="card h-36 animate-pulse" style="background: var(--bg-raised);"></div>
		{/each}
	</div>
{:else if providers.length === 0}
	<EmptyState
		title="No HTTP email providers configured"
		description="Connect AWS SES v2, Mailgun, Resend, or a custom HTTPS webhook to send invites, email verification, password resets, and magic links (zero SMTP required)."
	>
		{#snippet action()}
			<button type="button" class="btn btn-primary" onclick={openCreate}>
				<Plus class="h-4 w-4" />
				Add Email Provider
			</button>
		{/snippet}
	</EmptyState>
{:else}
	<div class="grid grid-cols-1 gap-4 md:grid-cols-2">
		{#each providers as p (p.id)}
			<div class="card flex flex-col justify-between p-4">
				<div class="space-y-2.5">
					<div class="flex items-start justify-between gap-2">
						<div>
							<div class="flex items-center gap-2">
								<Mail class="h-4 w-4" style="color: var(--accent-text);" />
								<h3 class="text-sm font-semibold" style="color: var(--text-primary);">{p.name}</h3>
							</div>
							<div class="font-mono text-xs" style="color: var(--text-muted);">{p.id}</div>
						</div>
						<Badge variant="primary">{providerLabel(p.provider_type)}</Badge>
					</div>

					<dl class="space-y-1 text-xs" style="color: var(--text-secondary);">
						<div class="flex justify-between gap-2">
							<dt style="color: var(--text-muted);">From</dt>
							<dd class="font-mono">
								{p.from_name ? `${p.from_name} <${p.from_address}>` : p.from_address}
							</dd>
						</div>
						{#if p.provider_type === 'ses' && p.aws_region}
							<div class="flex justify-between gap-2">
								<dt style="color: var(--text-muted);">AWS Region</dt>
								<dd class="font-mono">{p.aws_region}</dd>
							</div>
						{:else if p.provider_type === 'mailgun' && p.mailgun_domain}
							<div class="flex justify-between gap-2">
								<dt style="color: var(--text-muted);">Mailgun Domain</dt>
								<dd class="font-mono">{p.mailgun_domain}</dd>
							</div>
						{:else if p.provider_type === 'custom' && p.custom_url}
							<div class="flex justify-between gap-2">
								<dt style="color: var(--text-muted);">Endpoint</dt>
								<dd class="truncate font-mono">{p.custom_url}</dd>
							</div>
						{/if}
						<div class="flex justify-between gap-2">
							<dt style="color: var(--text-muted);">Credentials</dt>
							<dd>
								{#if p.has_api_key || p.has_aws_secret}
									<Badge variant="success">Configured (Masked)</Badge>
								{:else if p.provider_type === 'custom'}
									<Badge variant="neutral">Custom Headers</Badge>
								{:else}
									<Badge variant="warning">Not Set</Badge>
								{/if}
							</dd>
						</div>
					</dl>
				</div>

				<div
					class="mt-4 flex flex-wrap items-center justify-between gap-2 border-t pt-3"
					style="border-color: var(--border);"
				>
					<button
						type="button"
						class="btn btn-sm btn-secondary"
						onclick={() => openTestModal(p)}
					>
						<Send class="h-3.5 w-3.5" />
						Send Test Email
					</button>
					<div class="flex items-center gap-1">
						<button
							type="button"
							class="btn btn-xs btn-ghost"
							aria-label="Edit {p.name}"
							onclick={() => openEdit(p)}
						>
							<Pencil class="h-3.5 w-3.5" />
						</button>
						<button
							type="button"
							class="btn btn-xs btn-danger-ghost"
							disabled={busyId === p.id}
							aria-label="Delete {p.name}"
							onclick={() => handleDelete(p)}
						>
							<Trash2 class="h-3.5 w-3.5" />
						</button>
					</div>
				</div>
			</div>
		{/each}
	</div>
{/if}

<!-- Create / Edit Email Provider SlideOver -->
<SlideOver
	open={slideOpen}
	title={editingProvider ? `Edit ${editingProvider.name}` : 'Add Email Provider'}
	subtitle="HTTPS-only outbound email delivery (zero SMTP). Credentials are write-only and never returned."
	wide
	onClose={closeSlide}
>
	<form id="halo-email-provider-form" class="space-y-4" onsubmit={handleSave}>
		{#if formError}
			<div
				class="rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{formError}
			</div>
		{/if}

		<!-- Provider Type 4-Button Segmented Control -->
		<div>
			<span class="label">Provider Type</span>
			<div
				class="grid grid-cols-2 gap-1 rounded-lg border p-1 sm:grid-cols-4"
				style="background: var(--bg-surface); border-color: var(--border);"
				role="group"
				aria-label="Email provider type"
			>
				{#each PROVIDER_TYPES as pt (pt.value)}
					<button
						type="button"
						class="rounded-md px-2.5 py-2 text-xs font-medium"
						style={formType === pt.value
							? 'background: var(--accent); color: #fff;'
							: 'color: var(--text-secondary);'}
						aria-pressed={formType === pt.value}
						onclick={() => (formType = pt.value)}
					>
						{pt.label}
					</button>
				{/each}
			</div>
		</div>

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
			<div>
				<label class="label" for="ep-id">Provider ID</label>
				<input
					id="ep-id"
					class="input font-mono"
					placeholder="primary-mail"
					required
					disabled={Boolean(editingProvider)}
					bind:value={formId}
				/>
			</div>
			<div>
				<label class="label" for="ep-name">Display Name</label>
				<input
					id="ep-name"
					class="input"
					placeholder="Transactional Mail"
					required
					bind:value={formName}
				/>
			</div>
		</div>

		<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
			<div>
				<label class="label" for="ep-from">From Address</label>
				<input
					id="ep-from"
					type="email"
					class="input font-mono text-xs"
					placeholder="noreply@example.com"
					required
					bind:value={formFromAddress}
				/>
			</div>
			<div>
				<label class="label" for="ep-from-name">From Name</label>
				<input
					id="ep-from-name"
					class="input text-xs"
					placeholder="Example Auth"
					bind:value={formFromName}
				/>
			</div>
			<div>
				<label class="label" for="ep-reply">Reply-To (optional)</label>
				<input
					id="ep-reply"
					type="email"
					class="input font-mono text-xs"
					placeholder="support@example.com"
					bind:value={formReplyTo}
				/>
			</div>
		</div>

		<!-- Provider-Specific Fields ONLY -->
		<div
			class="space-y-4 rounded-xl border p-4"
			style="background: var(--bg-surface); border-color: var(--border);"
		>
			{#if formType === 'ses'}
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="ep-ses-region">AWS Region</label>
						<input
							id="ep-ses-region"
							class="input font-mono"
							placeholder="us-east-1"
							required
							bind:value={formAwsRegion}
						/>
					</div>
					<div>
						<label class="label" for="ep-ses-ak">AWS Access Key ID</label>
						<input
							id="ep-ses-ak"
							class="input font-mono"
							placeholder="AKIA…"
							required
							bind:value={formAwsAccessKeyId}
						/>
					</div>
				</div>
				<div>
					<div class="flex items-center justify-between gap-2">
						<label class="label" for="ep-ses-sk">AWS Secret Access Key</label>
						{#if editingProvider?.has_aws_secret}
							<Badge variant="success">Configured — leave blank to keep</Badge>
						{/if}
					</div>
					<div class="flex items-center gap-2">
						<input
							id="ep-ses-sk"
							type={formShowAwsSecret ? 'text' : 'password'}
							autocomplete="new-password"
							class="input font-mono text-xs"
							placeholder={editingProvider?.has_aws_secret ? '••••••••••••' : 'Paste secret access key'}
							required={!editingProvider?.has_aws_secret}
							bind:value={formAwsSecret}
						/>
						<button
							type="button"
							class="btn btn-sm btn-secondary shrink-0"
							aria-label={formShowAwsSecret ? 'Hide secret' : 'Show secret'}
							onclick={() => (formShowAwsSecret = !formShowAwsSecret)}
						>
							{#if formShowAwsSecret}
								<EyeOff class="h-3.5 w-3.5" />
							{:else}
								<Eye class="h-3.5 w-3.5" />
							{/if}
						</button>
					</div>
				</div>
			{:else if formType === 'mailgun'}
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="ep-mg-dom">Mailgun Domain</label>
						<input
							id="ep-mg-dom"
							class="input font-mono"
							placeholder="mg.example.com"
							required
							bind:value={formMailgunDomain}
						/>
					</div>
					<div>
						<label class="label" for="ep-mg-url">Mailgun Base URL</label>
						<input
							id="ep-mg-url"
							type="url"
							class="input font-mono text-xs"
							placeholder="https://api.mailgun.net"
							bind:value={formMailgunBaseUrl}
						/>
					</div>
				</div>
				<div>
					<div class="flex items-center justify-between gap-2">
						<label class="label" for="ep-mg-key">Mailgun API Key</label>
						{#if editingProvider?.has_api_key}
							<Badge variant="success">Configured — leave blank to keep</Badge>
						{/if}
					</div>
					<div class="flex items-center gap-2">
						<input
							id="ep-mg-key"
							type={formShowApiKey ? 'text' : 'password'}
							autocomplete="new-password"
							class="input font-mono text-xs"
							placeholder={editingProvider?.has_api_key ? '••••••••••••' : 'Paste Mailgun API key'}
							required={!editingProvider?.has_api_key}
							bind:value={formApiKey}
						/>
						<button
							type="button"
							class="btn btn-sm btn-secondary shrink-0"
							aria-label={formShowApiKey ? 'Hide API key' : 'Show API key'}
							onclick={() => (formShowApiKey = !formShowApiKey)}
						>
							{#if formShowApiKey}
								<EyeOff class="h-3.5 w-3.5" />
							{:else}
								<Eye class="h-3.5 w-3.5" />
							{/if}
						</button>
					</div>
				</div>
			{:else if formType === 'resend'}
				<div>
					<div class="flex items-center justify-between gap-2">
						<label class="label" for="ep-rs-key">Resend API Key</label>
						{#if editingProvider?.has_api_key}
							<Badge variant="success">Configured — leave blank to keep</Badge>
						{/if}
					</div>
					<div class="flex items-center gap-2">
						<input
							id="ep-rs-key"
							type={formShowApiKey ? 'text' : 'password'}
							autocomplete="new-password"
							class="input font-mono text-xs"
							placeholder={editingProvider?.has_api_key ? '••••••••••••' : 're_…'}
							required={!editingProvider?.has_api_key}
							bind:value={formApiKey}
						/>
						<button
							type="button"
							class="btn btn-sm btn-secondary shrink-0"
							aria-label={formShowApiKey ? 'Hide API key' : 'Show API key'}
							onclick={() => (formShowApiKey = !formShowApiKey)}
						>
							{#if formShowApiKey}
								<EyeOff class="h-3.5 w-3.5" />
							{:else}
								<Eye class="h-3.5 w-3.5" />
							{/if}
						</button>
					</div>
				</div>
			{:else}
				<div>
					<label class="label" for="ep-cust-url">HTTPS Endpoint URL</label>
					<input
						id="ep-cust-url"
						type="url"
						class="input font-mono text-xs"
						placeholder="https://mail-api.example.com/v1/send"
						required
						bind:value={formCustomUrl}
					/>
					<p class="field-hint">Must be a public HTTPS URL (SSRF-guarded at connect time).</p>
				</div>

				<div class="space-y-2">
					<div class="flex items-center justify-between gap-2">
						<span class="label !mb-0">Custom HTTP Headers</span>
						<button type="button" class="btn btn-xs btn-secondary" onclick={addHeaderRow}>
							<Plus class="h-3.5 w-3.5" />
							Add Header
						</button>
					</div>
					{#each formCustomHeaders as h (h._id)}
						<div class="grid grid-cols-1 gap-2 sm:grid-cols-[1fr_1.4fr_auto]">
							<input
								aria-label="Header name"
								class="input font-mono text-xs"
								placeholder="Authorization"
								bind:value={h.key}
							/>
							<input
								aria-label="Header value"
								class="input font-mono text-xs"
								placeholder="Bearer …"
								bind:value={h.value}
							/>
							<button
								type="button"
								class="btn btn-sm btn-danger-ghost"
								aria-label="Remove header"
								onclick={() => removeHeaderRow(h._id)}
							>
								<Trash2 class="h-3.5 w-3.5" />
							</button>
						</div>
					{/each}
				</div>

				<CodeEditor
					id="ep-cust-body"
					label="JSON Body Template"
					language="json"
					rows={7}
					hint={'Supports {{json .To}}, {{json .From}}, {{json .ReplyTo}}, {{json .Subject}}, {{json .HTML}}, and {{json .Text}}.'}
					bind:value={formCustomBody}
				/>
			{/if}
		</div>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={closeSlide}>Cancel</button>
		<button type="submit" form="halo-email-provider-form" class="btn btn-primary" disabled={saving}>
			{saving ? 'Saving…' : editingProvider ? 'Save Provider' : 'Add Provider'}
		</button>
	{/snippet}
</SlideOver>

<!-- Send Test Email Modal -->
<Modal
	open={Boolean(testTarget)}
	title={testTarget ? `Send Test Email · ${testTarget.name}` : 'Send Test Email'}
	subtitle="Verify credentials and outbound HTTPS delivery immediately."
	size="sm"
	onClose={() => (testTarget = null)}
>
	<form id="halo-test-email-form" class="space-y-4" onsubmit={handleSendTest}>
		<div>
			<label class="label" for="ep-test-to">Recipient Email</label>
			<input
				id="ep-test-to"
				type="email"
				class="input"
				placeholder="alice@example.com"
				required
				bind:value={testTo}
			/>
		</div>

		{#if testResult}
			<div
				class="flex items-start gap-2 rounded-lg border px-3 py-2 text-xs"
				style="background: var(--success-bg); border-color: var(--success-text); color: var(--success-text);"
			>
				<CheckCircle2 class="mt-0.5 h-4 w-4 shrink-0" />
				<div>
					<div class="font-semibold">Delivered cleanly!</div>
					{#if testResult.provider_message_id}
						<div class="mt-0.5 font-mono">Message ID: {testResult.provider_message_id}</div>
					{/if}
				</div>
			</div>
		{/if}

		{#if testError}
			<div
				class="flex items-start gap-2 rounded-lg border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				<AlertTriangle class="mt-0.5 h-4 w-4 shrink-0" />
				<span>{testError}</span>
			</div>
		{/if}
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary" onclick={() => (testTarget = null)}>
			Close
		</button>
		<button type="submit" form="halo-test-email-form" class="btn btn-primary" disabled={testSending}>
			<Send class="h-3.5 w-3.5" />
			{testSending ? 'Sending…' : 'Send Test'}
		</button>
	{/snippet}
</Modal>
