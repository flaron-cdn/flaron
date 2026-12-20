<script lang="ts">
	import { Save, Upload, Trash2, Monitor, Smartphone, Sun, Moon, RefreshCw, Eye } from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import {
		Badge,
		CodeEditor,
		CollapsibleSection,
		DirtyGuard,
		EmptyState,
		FilterableSelect
	} from '$lib/components';
	import type { SelectOption } from '$lib/components';
	import {
		defaultAuthPolicy,
		type HaloColorMode,
		type HaloRealmDTO,
		type HaloThemeAssetDTO,
		type HaloThemeConfigDTO,
		type HaloTemplatePreviewResponse
	} from '../haloTypes';

	interface Props {
		realms: HaloRealmDTO[];
		selectedRealmId: string;
		onSelectRealm: (id: string) => void;
		onRefresh: () => Promise<void>;
	}

	let { realms, selectedRealmId, onSelectRealm, onRefresh }: Props = $props();

	const PAGE_TEMPLATE_OPTIONS: SelectOption[] = [
		{ value: 'login', label: 'Sign In (/.edge/login)' },
		{ value: 'register', label: 'Sign Up (/.edge/register)' },
		{ value: 'mfa', label: 'Two-Factor Check (/.edge/mfa)' },
		{ value: 'account', label: 'Account Settings (/.edge/account)' },
		{ value: 'magic', label: 'Magic Link (/.edge/magic)' },
		{ value: 'forgot', label: 'Forgot Password (/.edge/forgot)' },
		{ value: 'reset', label: 'Reset Password (/.edge/reset)' }
	];

	const EMAIL_TEMPLATE_OPTIONS: SelectOption[] = [
		{ value: 'verify', label: 'Email Verification' },
		{ value: 'invite', label: 'User Invite' },
		{ value: 'magic_link', label: 'Magic Sign-In Link' },
		{ value: 'reset', label: 'Password Reset' },
		{ value: 'email_change_verify', label: 'Email Change Confirmation' },
		{ value: 'security_alert', label: 'Security Alert' }
	];

	const PREVIEW_TEMPLATE_OPTIONS: SelectOption[] = [
		...PAGE_TEMPLATE_OPTIONS.map((o) => ({ value: `page:${o.value}`, label: `Page · ${o.label}` })),
		...EMAIL_TEMPLATE_OPTIONS.map((o) => ({ value: `email:${o.value}`, label: `Email · ${o.label}` }))
	];

	let realm = $derived(realms.find((r) => r.id === selectedRealmId) ?? null);
	let realmOptions = $derived<SelectOption[]>(
		realms.map((r) => ({ value: r.id, label: r.display_name, description: r.id }))
	);

	// Editable theme state
	let brandName = $state('');
	let logoUrl = $state('');
	let accentColor = $state('#4f46e5');
	let colorMode = $state<HaloColorMode>('auto');
	let supportUrl = $state('');
	let privacyUrl = $state('');
	let termsUrl = $state('');
	let customCss = $state('');
	let pageTemplates = $state<Record<string, string>>({});
	let emailTemplates = $state<Record<string, string>>({});
	let emailSubjects = $state<Record<string, string>>({});
	let assets = $state<Record<string, HaloThemeAssetDTO>>({});

	let selectedPageKey = $state('login');
	let selectedEmailKey = $state('verify');
	let cssOpen = $state(false);
	let pageTplOpen = $state(false);
	let emailTplOpen = $state(false);

	let initialSnap = $state('');
	let saving = $state(false);
	let fileInputEl = $state<HTMLInputElement | null>(null);

	// Live preview state
	let previewKey = $state('page:login');
	let previewViewport = $state<'desktop' | 'mobile'>('desktop');
	let previewScheme = $state<'light' | 'dark'>('light');
	let previewHtml = $state('');
	let previewLoading = $state(false);
	let previewError = $state('');

	function buildTheme(): HaloThemeConfigDTO {
		const cleanMap = (m: Record<string, string>): Record<string, string> => {
			const out: Record<string, string> = {};
			for (const [k, v] of Object.entries(m)) {
				if (v.trim()) out[k] = v;
			}
			return out;
		};
		return {
			brand_name: brandName.trim(),
			logo_url: logoUrl.trim(),
			accent_color: accentColor.trim() || '#4f46e5',
			color_mode: colorMode,
			custom_css: customCss,
			page_templates: cleanMap(pageTemplates),
			email_templates: cleanMap(emailTemplates),
			email_subjects: cleanMap(emailSubjects),
			assets,
			support_url: supportUrl.trim(),
			privacy_url: privacyUrl.trim(),
			terms_url: termsUrl.trim()
		};
	}

	function hydrate(r: HaloRealmDTO | null) {
		const th = r?.theme;
		brandName = th?.brand_name ?? r?.display_name ?? '';
		logoUrl = th?.logo_url ?? '';
		accentColor = th?.accent_color || '#4f46e5';
		colorMode = (th?.color_mode as HaloColorMode) || 'auto';
		supportUrl = th?.support_url ?? '';
		privacyUrl = th?.privacy_url ?? '';
		termsUrl = th?.terms_url ?? '';
		customCss = th?.custom_css ?? '';
		pageTemplates = { ...(th?.page_templates ?? {}) };
		emailTemplates = { ...(th?.email_templates ?? {}) };
		emailSubjects = { ...(th?.email_subjects ?? {}) };
		assets = th?.assets ? structuredClone(th.assets) : {};
		currentPageTemplate = pageTemplates[selectedPageKey] ?? '';
		currentEmailTemplate = emailTemplates[selectedEmailKey] ?? '';
		initialSnap = JSON.stringify(buildTheme());
	}

	let hydratedRealmId = '';
	$effect(() => {
		const id = realm?.id ?? '';
		if (id !== hydratedRealmId) {
			hydratedRealmId = id;
			hydrate(realm);
			if (id) refreshPreview();
		}
	});

	let dirty = $derived(Boolean(realm) && initialSnap !== '' && JSON.stringify(buildTheme()) !== initialSnap);

	let currentPageTemplate = $state('');
	let currentEmailTemplate = $state('');
	let activeEmailSubject = $derived(emailSubjects[selectedEmailKey] ?? '');

	$effect(() => {
		const val = currentPageTemplate;
		const key = selectedPageKey;
		if ((pageTemplates[key] ?? '') !== val) {
			pageTemplates = { ...pageTemplates, [key]: val };
		}
	});

	$effect(() => {
		const val = currentEmailTemplate;
		const key = selectedEmailKey;
		if ((emailTemplates[key] ?? '') !== val) {
			emailTemplates = { ...emailTemplates, [key]: val };
		}
	});

	function selectPageKey(nextKey: string) {
		const clean = nextKey || 'login';
		selectedPageKey = clean;
		currentPageTemplate = pageTemplates[clean] ?? '';
	}

	function selectEmailKey(nextKey: string) {
		const clean = nextKey || 'verify';
		selectedEmailKey = clean;
		currentEmailTemplate = emailTemplates[clean] ?? '';
	}

	function updatePageTemplate(val: string) {
		currentPageTemplate = val;
		pageTemplates = { ...pageTemplates, [selectedPageKey]: val };
	}

	function updateEmailSubject(val: string) {
		emailSubjects = { ...emailSubjects, [selectedEmailKey]: val };
	}

	function arrayBufferToBase64(buf: ArrayBuffer): string {
		const bytes = new Uint8Array(buf);
		let bin = '';
		const chunk = 0x8000;
		for (let i = 0; i < bytes.length; i += chunk) {
			bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
		}
		return btoa(bin);
	}

	async function handleAssetUpload(e: Event) {
		const input = e.currentTarget as HTMLInputElement;
		const file = input.files?.[0];
		if (!file) return;
		if (file.size > 256 * 1024) {
			toastStore.error('Brand asset must be 256 KiB or smaller.');
			input.value = '';
			return;
		}
		const safeName = file.name.replace(/[^a-zA-Z0-9._-]/g, '-');
		try {
			const buf = await file.arrayBuffer();
			const b64 = arrayBufferToBase64(buf);
			assets = {
				...assets,
				[safeName]: {
					content_type: file.type || 'application/octet-stream',
					data_base64: b64,
					size_bytes: file.size
				}
			};
			if (!logoUrl.trim()) {
				logoUrl = `/.edge/assets/${safeName}`;
			}
			toastStore.success(`Attached "${safeName}". Save branding to publish.`);
		} catch {
			toastStore.error('Could not read uploaded file.');
		} finally {
			input.value = '';
		}
	}

	function removeAsset(name: string) {
		const next = { ...assets };
		delete next[name];
		assets = next;
	}

	function buildFallbackPreviewHtml(): string {
		const isDark = previewScheme === 'dark';
		const bg = isDark ? '#0f172a' : '#f8fafc';
		const card = isDark ? '#1e293b' : '#ffffff';
		const fg = isDark ? '#f1f5f9' : '#0f172a';
		const muted = isDark ? '#94a3b8' : '#64748b';
		const border = isDark ? '#334155' : '#e2e8f0';
		const title = (brandName || realm?.display_name || 'Example Auth')
			.replace(/&/g, '&amp;')
			.replace(/</g, '&lt;');
		const accent = /^#[0-9a-fA-F]{3,8}$/.test(accentColor.trim()) ? accentColor.trim() : '#4f46e5';
		const [, tplName] = previewKey.split(':');
		return `<!doctype html><html><head><meta charset="utf-8"><style>
body{margin:0;padding:24px;font-family:system-ui,sans-serif;background:${bg};color:${fg};display:flex;justify-content:center}
.box{width:100%;max-width:360px;background:${card};border:1px solid ${border};border-radius:14px;padding:24px}
h1{font-size:18px;margin:0 0 6px}p{font-size:13px;color:${muted};margin:0 0 18px}
input{width:100%;box-sizing:border-box;padding:9px 11px;border-radius:8px;border:1px solid ${border};background:${bg};color:${fg};margin-bottom:10px}
button{width:100%;padding:10px;border-radius:8px;border:none;background:${accent};color:#fff;font-weight:600}
</style></head><body><div class="box"><h1>${title}</h1><p>Preview of ${tplName || 'login'} template</p><input placeholder="alice@example.com"><button>Continue</button></div></body></html>`;
	}

	let previewSeq = 0;
	async function refreshPreview() {
		if (!realm) return;
		const seq = ++previewSeq;
		const [kind, template] = previewKey.split(':');
		previewLoading = true;
		previewError = '';
		try {
			const res = await api.post<HaloTemplatePreviewResponse>(
				`/api/v1/halo/realms/${enc(realm.id)}/templates/preview`,
				{
					kind: kind || 'page',
					template: template || 'login',
					color_mode: previewScheme,
					theme: buildTheme()
				}
			);
			if (seq !== previewSeq) return;
			previewHtml = res?.html || buildFallbackPreviewHtml();
		} catch (err) {
			if (seq !== previewSeq) return;
			previewError = err instanceof ApiError ? err.message : 'Preview endpoint unavailable; showing local mockup.';
			previewHtml = buildFallbackPreviewHtml();
		} finally {
			if (seq === previewSeq) previewLoading = false;
		}
	}

	async function handleSave() {
		if (!realm) return;
		saving = true;
		try {
			await api.put(`/api/v1/halo/realms/${enc(realm.id)}`, {
				display_name: realm.display_name,
				rp_id: realm.rp_id ?? '',
				rp_name: realm.rp_name ?? '',
				cookie_domain: realm.cookie_domain ?? '',
				cookie_name: realm.cookie_name ?? '',
				session_ttl_days: realm.session_ttl_days ?? 14,
				jwt_algorithm: realm.jwt_algorithm ?? 'ES256',
				jwt_ttl_seconds: realm.jwt_ttl_seconds ?? 300,
				jwt_header_name: realm.jwt_header_name ?? 'X-Halo-JWT',
				jwt_issuer: realm.jwt_issuer ?? '',
				jwt_audience: realm.jwt_audience ?? '',
				email_provider_id: realm.email_provider_id ?? '',
				auth_policy: realm.auth_policy ?? defaultAuthPolicy(),
				theme: buildTheme()
			});
			initialSnap = JSON.stringify(buildTheme());
			toastStore.success(`Saved branding and templates for "${realm.display_name}".`);
			await onRefresh();
			await refreshPreview();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to save templates');
		} finally {
			saving = false;
		}
	}
</script>

{#if realms.length === 0}
	<EmptyState
		title="Create a realm first"
		description="Branding and templates are configured per realm."
	/>
{:else}
	<div class="space-y-4">
		<!-- Top Realm Picker + Save Bar -->
		<div class="flex flex-wrap items-center justify-between gap-3">
			<div class="w-64">
				<FilterableSelect
					size="sm"
					ariaLabel="Select realm"
					value={selectedRealmId}
					options={realmOptions}
					onchange={(v) => onSelectRealm(v)}
				/>
			</div>
			<div class="flex items-center gap-2">
				<button
					type="button"
					class="btn btn-sm btn-secondary"
					disabled={previewLoading}
					onclick={refreshPreview}
				>
					<Eye class="h-3.5 w-3.5" />
					Update Preview
				</button>
				<button
					type="button"
					class="btn btn-sm btn-primary"
					disabled={saving || !dirty}
					onclick={handleSave}
				>
					<Save class="h-3.5 w-3.5" />
					{saving ? 'Saving…' : 'Save Branding'}
				</button>
			</div>
		</div>

		<!-- Responsive 2-Column Layout -->
		<div class="grid grid-cols-1 gap-6 lg:grid-cols-12">
			<!-- Left 7 cols: Structured Branding + Collapsible Template Editors -->
			<div class="space-y-4 lg:col-span-7">
				<div class="card">
					<div class="card-header">
						<h2 class="text-sm font-semibold" style="color: var(--text-primary);">
							Brand Identity
						</h2>
					</div>
					<div class="card-body space-y-4">
						<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
							<div>
								<label class="label" for="tpl-brand">Brand Name</label>
								<input
									id="tpl-brand"
									class="input"
									placeholder="Example Accounts"
									bind:value={brandName}
								/>
							</div>
							<div>
								<label class="label" for="tpl-accent">Accent Color</label>
								<div class="flex items-center gap-2">
									<input
										type="color"
										aria-label="Pick accent color"
										class="h-9 w-10 cursor-pointer rounded border bg-transparent p-0.5"
										style="border-color: var(--border);"
										bind:value={accentColor}
									/>
									<input
										id="tpl-accent"
										class="input font-mono text-xs"
										placeholder="#4f46e5"
										bind:value={accentColor}
									/>
								</div>
							</div>
						</div>

						<div>
							<span class="label">Default Color Mode</span>
							<div
								class="grid grid-cols-3 gap-1 rounded-lg border p-1"
								style="background: var(--bg-surface); border-color: var(--border);"
							>
								{#each (['auto', 'light', 'dark'] as const) as mode (mode)}
									<button
										type="button"
										class="rounded-md px-3 py-1.5 text-xs font-medium capitalize"
										style={colorMode === mode
											? 'background: var(--accent); color: #fff;'
											: 'color: var(--text-secondary);'}
										onclick={() => (colorMode = mode)}
									>
										{mode}
									</button>
								{/each}
							</div>
						</div>

						<div class="space-y-2">
							<label class="label" for="tpl-logo">Logo URL</label>
							<div class="flex flex-wrap items-center gap-2">
								<input
									id="tpl-logo"
									class="input flex-1 font-mono text-xs"
									placeholder="https://example.com/logo.svg or /.edge/assets/logo.svg"
									bind:value={logoUrl}
								/>
								<label for="tpl-asset-upload" class="btn btn-sm btn-secondary cursor-pointer">
									<Upload class="h-3.5 w-3.5" />
									Upload Asset
								</label>
								<input
									bind:this={fileInputEl}
									id="tpl-asset-upload"
									type="file"
									accept="image/*,.svg"
									class="sr-only"
									onchange={handleAssetUpload}
								/>
							</div>
							{#if Object.keys(assets).length > 0}
								<div class="flex flex-wrap gap-1.5 pt-1">
									{#each Object.keys(assets) as name (name)}
										<span
											class="inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px]"
											style="border-color: var(--border); color: var(--text-secondary);"
										>
											/.edge/assets/{name}
											<button
												type="button"
												class="hover:opacity-75"
												aria-label="Remove asset {name}"
												onclick={() => removeAsset(name)}
											>
												<Trash2 class="h-3 w-3" />
											</button>
										</span>
									{/each}
								</div>
							{/if}
						</div>

						<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
							<div>
								<label class="label text-xs" for="tpl-support">Support URL</label>
								<input
									id="tpl-support"
									type="url"
									class="input font-mono text-xs"
									placeholder="https://example.com/help"
									bind:value={supportUrl}
								/>
							</div>
							<div>
								<label class="label text-xs" for="tpl-privacy">Privacy URL</label>
								<input
									id="tpl-privacy"
									type="url"
									class="input font-mono text-xs"
									placeholder="https://example.com/privacy"
									bind:value={privacyUrl}
								/>
							</div>
							<div>
								<label class="label text-xs" for="tpl-terms">Terms URL</label>
								<input
									id="tpl-terms"
									type="url"
									class="input font-mono text-xs"
									placeholder="https://example.com/terms"
									bind:value={termsUrl}
								/>
							</div>
						</div>
					</div>
				</div>

				<CollapsibleSection
					title="Custom CSS"
					subtitle="Injected inside a nonce-protected style block on hosted auth pages."
					summary={customCss.trim() ? 'Customized' : 'Default styles'}
					bind:open={cssOpen}
				>
					<CodeEditor
						id="tpl-custom-css"
						label="Stylesheet"
						language="css"
						rows={8}
						placeholder=".halo-card &#123; border-radius: 16px; &#125;"
						bind:value={customCss}
					/>
				</CollapsibleSection>

				<CollapsibleSection
					title="Page Templates (Advanced Go HTML)"
					subtitle="Override individual /.edge/* HTML views. Leave empty to use built-in accessible defaults."
					summary="{Object.values(pageTemplates).filter((v) => v.trim()).length} overridden"
					bind:open={pageTplOpen}
				>
					<div class="space-y-3">
						<div>
							<label class="label" for="tpl-page-select">Select Page</label>
							<FilterableSelect
								id="tpl-page-select"
								value={selectedPageKey}
								options={PAGE_TEMPLATE_OPTIONS}
								onchange={(v) => selectPageKey(v)}
							/>
						</div>
						<CodeEditor
							id="tpl-page-code"
							label="HTML Template ({selectedPageKey})"
							language="html"
							rows={10}
							placeholder="Leave blank to use Flaron's default template…"
							bind:value={currentPageTemplate}
						/>
						<div class="flex justify-end">
							<button
								type="button"
								class="btn btn-xs btn-ghost"
								disabled={!currentPageTemplate}
								onclick={() => updatePageTemplate('')}
							>
								Reset to Default
							</button>
						</div>
					</div>
				</CollapsibleSection>

				<CollapsibleSection
					title="Email Templates & Subjects"
					subtitle="Customize subjects and HTML bodies for outbound transactional auth emails."
					summary="{Object.values(emailTemplates).filter((v) => v.trim()).length} customized"
					bind:open={emailTplOpen}
				>
					<div class="space-y-3">
						<div>
							<label class="label" for="tpl-email-select">Select Email</label>
							<FilterableSelect
								id="tpl-email-select"
								value={selectedEmailKey}
								options={EMAIL_TEMPLATE_OPTIONS}
								onchange={(v) => selectEmailKey(v)}
							/>
						</div>
						<div>
							<label class="label" for="tpl-email-subject">Subject Line</label>
							<input
								id="tpl-email-subject"
								class="input text-xs"
								placeholder="Leave blank for default subject"
								value={activeEmailSubject}
								oninput={(e) => updateEmailSubject((e.currentTarget as HTMLInputElement).value)}
							/>
						</div>
						<CodeEditor
							id="tpl-email-body"
							label="HTML Body Template ({selectedEmailKey})"
							language="html"
							rows={8}
							placeholder="Leave blank for default transactional email layout…"
							bind:value={currentEmailTemplate}
						/>
					</div>
				</CollapsibleSection>
			</div>

			<!-- Right 5 cols: Sticky Sandboxed Preview -->
			<div class="lg:col-span-5">
				<div class="card overflow-hidden lg:sticky lg:top-6">
					<div class="card-header flex flex-wrap items-center justify-between gap-2">
						<div class="flex items-center gap-2">
							<h2 class="text-sm font-semibold" style="color: var(--text-primary);">Live Preview</h2>
							<Badge variant="neutral">Sandboxed</Badge>
						</div>
						<div class="flex items-center gap-1">
							<button
								type="button"
								class="btn btn-xs {previewViewport === 'desktop' ? 'btn-primary' : 'btn-ghost'}"
								aria-label="Desktop preview"
								onclick={() => (previewViewport = 'desktop')}
							>
								<Monitor class="h-3.5 w-3.5" />
							</button>
							<button
								type="button"
								class="btn btn-xs {previewViewport === 'mobile' ? 'btn-primary' : 'btn-ghost'}"
								aria-label="Mobile preview"
								onclick={() => (previewViewport = 'mobile')}
							>
								<Smartphone class="h-3.5 w-3.5" />
							</button>
							<button
								type="button"
								class="btn btn-xs btn-ghost"
								aria-label="Toggle preview light or dark mode"
								onclick={() => {
									previewScheme = previewScheme === 'light' ? 'dark' : 'light';
									refreshPreview();
								}}
							>
								{#if previewScheme === 'light'}
									<Sun class="h-3.5 w-3.5" />
								{:else}
									<Moon class="h-3.5 w-3.5" />
								{/if}
							</button>
							<button
								type="button"
								class="btn btn-xs btn-ghost"
								aria-label="Refresh preview"
								onclick={refreshPreview}
							>
								<RefreshCw class="h-3.5 w-3.5 {previewLoading ? 'animate-spin' : ''}" />
							</button>
						</div>
					</div>
					<div class="space-y-3 p-3">
						<FilterableSelect
							size="sm"
							ariaLabel="Template to preview"
							value={previewKey}
							options={PREVIEW_TEMPLATE_OPTIONS}
							onchange={(v) => {
								previewKey = v || 'page:login';
								refreshPreview();
							}}
						/>
						{#if previewError}
							<p class="text-[11px]" style="color: var(--text-muted);">{previewError}</p>
						{/if}
						<div
							class="flex justify-center rounded-lg border p-2"
							style="background: var(--bg-inset); border-color: var(--border);"
						>
							<iframe
								title="Sandboxed Halo template preview"
								sandbox=""
								srcdoc={previewHtml}
								class="h-[440px] rounded border transition-all"
								style="width: {previewViewport === 'mobile' ? '340px' : '100%'}; border-color: var(--border);"
							></iframe>
						</div>
					</div>
				</div>
			</div>
		</div>

		<DirtyGuard
			{dirty}
			{saving}
			message="Unsaved branding or template changes."
			onSave={handleSave}
			onReset={() => hydrate(realm)}
		/>
	</div>
{/if}
