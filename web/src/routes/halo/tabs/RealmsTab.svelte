<script lang="ts">
	import {
		Plus,
		Pencil,
		Trash2,
		AlertTriangle,
		ExternalLink,
		Globe,
		KeyRound,
		RotateCw,
		ShieldCheck
	} from 'lucide-svelte';
	import { api, ApiError, enc } from '$lib/api';
	import { toastStore } from '$lib/toast.svelte';
	import { confirmStore } from '$lib/confirm.svelte';
	import {
		Badge,
		CollapsibleSection,
		DataTable,
		FilterableMultiSelect,
		FilterableSelect,
		SlideOver,
		ToggleSwitch
	} from '$lib/components';
	import type { ColumnDef, SelectOption } from '$lib/components';
	import type { EdgeNode, EdgeSovereigntyPolicy, SovereigntyPolicyGroup } from '$lib/types';
	import {
		BUILTIN_PROFILE_FIELDS,
		defaultAuthPolicy,
		type HaloCustomFieldType,
		type HaloEmailMode,
		type HaloEmailProviderDTO,
		type HaloFieldRequirement,
		type HaloJWTAlgorithm,
		type HaloLoginMethod,
		type HaloMFAPolicy,
		type HaloPasswordCharClass,
		type HaloPasswordComboMode,
		type HaloProfileFieldPolicyDTO,
		type HaloRealmDTO,
		type HaloRealmRequest,
		type HaloRegistrationMode
	} from '../haloTypes';

	interface Props {
		realms: HaloRealmDTO[];
		emailProviders: HaloEmailProviderDTO[];
		sovereigntyGroups?: SovereigntyPolicyGroup[];
		edges?: EdgeNode[];
		boundDomainsByRealm: Record<string, string[]>;
		loading: boolean;
		createSignal: number;
		onRefresh: () => Promise<void>;
	}

	let {
		realms,
		emailProviders,
		sovereigntyGroups = [],
		edges = [],
		boundDomainsByRealm,
		loading,
		createSignal,
		onRefresh
	}: Props = $props();

	type RealmRow = HaloRealmDTO & Record<string, unknown>;

	interface EditableCustomField {
		_id: number;
		key: string;
		label: string;
		field_type: HaloCustomFieldType;
		optionsText: string;
		requirement: HaloFieldRequirement;
		user_editable: boolean;
		include_in_jwt: boolean;
	}

	const EMAIL_MODE_OPTIONS: SelectOption[] = [
		{
			value: 'required_verified',
			label: 'Required & Verified',
			description: 'Users must provide and verify an email address before signing in'
		},
		{
			value: 'required_unverified',
			label: 'Required (No Verification)',
			description: 'Email is required at signup without blocking on verification'
		},
		{
			value: 'optional',
			label: 'Optional',
			description: 'Users may add an email for recovery or magic links'
		},
		{
			value: 'none',
			label: 'None (Username Only)',
			description: 'No email collected — username + password or passkey only'
		}
	];

	const CUSTOM_FIELD_TYPE_OPTIONS: SelectOption[] = [
		{ value: 'text', label: 'Text' },
		{ value: 'email', label: 'Email' },
		{ value: 'tel', label: 'Phone' },
		{ value: 'url', label: 'URL' },
		{ value: 'select', label: 'Choice List' },
		{ value: 'boolean', label: 'Yes / No' }
	];

	const JWT_ALG_OPTIONS: SelectOption[] = [
		{ value: 'ES256', label: 'ES256', description: 'ECDSA P-256 (default, fast & compact)' },
		{ value: 'RS256', label: 'RS256', description: 'RSA-2048 (broad OIDC compatibility)' },
		{ value: 'EdDSA', label: 'EdDSA', description: 'Ed25519 (modern Edwards-curve signing)' }
	];

	const PW_STRENGTH_OPTIONS: SelectOption[] = [
		{ value: '0', label: 'Off (0)', description: 'No entropy/pattern check' },
		{ value: '1', label: '1 — Weak', description: 'Blocks trivial passwords' },
		{ value: '2', label: '2 — Fair', description: 'Moderate guesswork resistance' },
		{ value: '3', label: '3 — Strong (Recommended)', description: 'Resists targeted & offline cracking' },
		{ value: '4', label: '4 — Very Strong', description: 'High-entropy passphrase or random string' }
	];

	const PW_MIN_CLASSES_OPTIONS: SelectOption[] = [
		{ value: '0', label: 'Off (0)' },
		{ value: '1', label: '1 of 4' },
		{ value: '2', label: '2 of 4' },
		{ value: '3', label: '3 of 4' },
		{ value: '4', label: 'All 4' }
	];

	const PW_CHAR_CLASS_OPTIONS: SelectOption[] = [
		{ value: 'upper', label: 'Uppercase (A-Z)' },
		{ value: 'lower', label: 'Lowercase (a-z)' },
		{ value: 'digit', label: 'Digits (0-9)' },
		{ value: 'special', label: 'Special (!@#…)' }
	];

	const PW_STRENGTH_NAMES = ['Off', 'Weak', 'Fair', 'Strong', 'Very Strong'];

	interface PwPreset {
		id: string;
		label: string;
		min_length: number;
		min_strength: number;
		min_char_classes: number;
		min_chars_per_class: number;
		required_classes: HaloPasswordCharClass[];
		combination_mode: HaloPasswordComboMode;
		check_breached_passwords: boolean;
		check_hibp: boolean;
		hibp_min_count: number;
		reject_user_context: boolean;
	}

	const PW_PRESETS: PwPreset[] = [
		{
			id: 'passphrase',
			label: 'Modern Passphrase',
			min_length: 12,
			min_strength: 3,
			min_char_classes: 0,
			min_chars_per_class: 1,
			required_classes: [],
			combination_mode: 'and',
			check_breached_passwords: true,
			check_hibp: true,
			hibp_min_count: 1,
			reject_user_context: true
		},
		{
			id: 'mix_or_strong',
			label: 'Mix OR Strong',
			min_length: 12,
			min_strength: 3,
			min_char_classes: 3,
			min_chars_per_class: 2,
			required_classes: [],
			combination_mode: 'or',
			check_breached_passwords: true,
			check_hibp: true,
			hibp_min_count: 1,
			reject_user_context: true
		},
		{
			id: 'strict',
			label: 'Strict',
			min_length: 12,
			min_strength: 3,
			min_char_classes: 3,
			min_chars_per_class: 2,
			required_classes: [],
			combination_mode: 'and',
			check_breached_passwords: true,
			check_hibp: true,
			hibp_min_count: 1,
			reject_user_context: true
		}
	];

	const REGISTRATION_MODES: Array<{ value: HaloRegistrationMode; label: string }> = [
		{ value: 'closed', label: 'Closed' },
		{ value: 'invite_only', label: 'Invite Only' },
		{ value: 'open', label: 'Open' }
	];

	const MFA_POLICIES: Array<{ value: HaloMFAPolicy; label: string }> = [
		{ value: 'off', label: 'Off' },
		{ value: 'optional', label: 'Optional' },
		{ value: 'required', label: 'Required' }
	];

	const REQUIREMENTS: Array<{ value: HaloFieldRequirement; label: string }> = [
		{ value: 'hidden', label: 'Hidden' },
		{ value: 'optional', label: 'Optional' },
		{ value: 'required', label: 'Required' }
	];

	const LOGIN_METHOD_LABELS: Record<HaloLoginMethod, { label: string; desc: string }> = {
		password: { label: 'Password', desc: 'Traditional username/email + password sign-in' },
		passkey: { label: 'Passkey (WebAuthn)', desc: 'Passwordless biometrics or hardware security keys' },
		magic_link: { label: 'Magic Link', desc: 'One-time sign-in link sent via email' },
		totp: { label: 'Authenticator App (TOTP)', desc: '6-digit code second factor + recovery codes' }
	};

	let slideOpen = $state(false);
	let editingRealm = $state<HaloRealmDTO | null>(null);
	let saving = $state(false);
	let busyId = $state<string | null>(null);
	let formError = $state('');

	// Essentials
	let formId = $state('');
	let formDisplayName = $state('');
	let formCookieDomain = $state('');
	let formRpId = $state('');
	let formRpName = $state('');
	let formDefaultReturnUrl = $state('');
	let formMethodPassword = $state(true);
	let formMethodPasskey = $state(true);
	let formMethodMagicLink = $state(false);
	let formMethodTotp = $state(true);
	let formAllowDeviceApproval = $state(true);
	let formMfaPolicy = $state<HaloMFAPolicy>('optional');
	let formRegistrationMode = $state<HaloRegistrationMode>('invite_only');
	let formEmailMode = $state<HaloEmailMode>('required_verified');
	let formEmailProviderId = $state('');

	// Collapsed 1: Profile Fields & Custom Attributes
	let fieldsSectionOpen = $state(false);
	let formFieldPolicies = $state<HaloProfileFieldPolicyDTO[]>([]);
	let nextCustomFieldId = 1;
	let formCustomFields = $state<EditableCustomField[]>([]);

	// Collapsed 2: Anti-Bot & Password Security
	let securitySectionOpen = $state(false);
	let formRequireFormGate = $state(true);
	let formCheckBreached = $state(true);
	let formPowDifficulty = $state(0);
	let formPwMinLength = $state(12);
	let formPwMinStrength = $state(0);
	let formPwMinCharClasses = $state(0);
	let formPwMinCharsPerClass = $state(1);
	let formPwRequiredClasses = $state<HaloPasswordCharClass[]>([]);
	let formPwComboMode = $state<HaloPasswordComboMode>('and');
	let formPwCheckHibp = $state(false);
	let formPwHibpMinCount = $state(1);
	let formPwRejectUserContext = $state(false);

	// Collapsed 3: Data Residency & Encryption
	let residencySectionOpen = $state(false);
	let formSovereigntyGroupId = $state('');
	let formEncryptUsersAtRest = $state(false);
	let rotatingDek = $state(false);

	// Collapsed 4: Delegated Administration
	let delegatedSectionOpen = $state(false);
	let formRealmAdminRoles = $state<string[]>([]);
	let formRealmOwnerRoles = $state<string[]>([]);

	// Collapsed 5: Sessions, Tokens & JWT
	let sessionsSectionOpen = $state(false);
	let formCookieName = $state('');
	let formSessionTtlDays = $state(14);
	let formJwtAlg = $state<HaloJWTAlgorithm>('ES256');
	let formJwtTtlSeconds = $state(300);
	let formJwtHeaderName = $state('X-Halo-JWT');
	let formJwtIssuer = $state('');
	let formJwtAudience = $state('');
	let formResetTtlMin = $state(30);
	let formInviteTtlHours = $state(72);
	let formMagicTtlMin = $state(15);
	let formVerifyTtlHours = $state(24);

	let lastCreateSignal = 0;
	$effect(() => {
		if (createSignal > lastCreateSignal) {
			lastCreateSignal = createSignal;
			openCreate();
		}
	});

	let emailProviderOptions = $derived<SelectOption[]>([
		{ value: '', label: 'None (Email features disabled)', description: 'No outbound email provider attached' },
		...emailProviders.map((p) => ({
			value: p.id,
			label: p.name,
			description: `${p.provider_type.toUpperCase()} · ${p.from_address}`
		}))
	]);

	let delegatedRoleOptions = $derived<SelectOption[]>(
		(editingRealm?.role_definitions ?? []).map((r) => ({
			value: r.name,
			label: r.label ? `${r.label} (${r.name})` : r.name,
			description: r.description || undefined
		}))
	);

	let delegatedSummary = $derived.by(() => {
		const a = formRealmAdminRoles.length;
		const o = formRealmOwnerRoles.length;
		if (a === 0 && o === 0) return 'Per-user tier only';
		return `${a} admin · ${o} owner role(s)`;
	});

	let sovereigntyGroupOptions = $derived<SelectOption[]>([
		{ value: '', label: 'None — All Edge PoPs', description: 'Allow all healthy PoPs to authenticate users' },
		...sovereigntyGroups.map((g) => ({
			value: g.id,
			label: g.name,
			badge: g.policy?.mode || 'unrestricted',
			description: `${g.compliant_count} compliant · ${g.excluded_count} excluded PoPs`
		}))
	]);

	function nodeMatchesPolicy(node: EdgeNode, policy: EdgeSovereigntyPolicy): boolean {
		const mode = policy.mode || 'unrestricted';
		if (mode === 'unrestricted') return true;
		const idMatch = (policy.node_ids ?? []).includes(node.id);
		const country = (node.country ?? '').trim().toUpperCase();
		const continent = (node.continent ?? '').trim().toUpperCase();
		const countryMatch = Boolean(country) && (policy.countries ?? []).map((c) => c.toUpperCase()).includes(country);
		const continentMatch = Boolean(continent) && (policy.continents ?? []).map((c) => c.toUpperCase()).includes(continent);
		const hasGeo = Boolean(country || continent);
		const matched = idMatch || countryMatch || continentMatch;
		if (mode === 'allow') {
			if (!hasGeo && !idMatch && policy.fail_closed_unknown_geo) return false;
			return matched;
		}
		if (mode === 'deny') {
			if (!hasGeo && !idMatch && policy.fail_closed_unknown_geo) return false;
			return !matched;
		}
		return true;
	}

	let compliancePreview = $derived.by(() => {
		const group = sovereigntyGroups.find((g) => g.id === formSovereigntyGroupId) ?? null;
		const inlineRestricted = Boolean(
			editingRealm?.sovereignty?.mode && editingRealm.sovereignty.mode !== 'unrestricted'
		);
		const sameAsSaved =
			Boolean(editingRealm) && formSovereigntyGroupId === (editingRealm?.sovereignty_group_id || '');

		if (sameAsSaved && editingRealm?.effective_sovereignty?.restricted) {
			const eff = editingRealm.effective_sovereignty;
			return {
				label: eff.group_name || eff.source_label || 'Sovereignty policy',
				compliantCount: eff.compliant_count,
				excludedCount: eff.excluded_count,
				compliantNodes: eff.compliant_nodes ?? [],
				excludedNodes: eff.excluded_nodes ?? []
			};
		}
		if (group) {
			const compliantNodes: string[] = [];
			const excludedNodes: string[] = [];
			if (edges.length > 0 && group.policy) {
				for (const node of edges) {
					if (nodeMatchesPolicy(node, group.policy)) compliantNodes.push(node.id);
					else excludedNodes.push(node.id);
				}
			}
			return {
				label: group.name,
				compliantCount: edges.length > 0 ? compliantNodes.length : group.compliant_count,
				excludedCount: edges.length > 0 ? excludedNodes.length : group.excluded_count,
				compliantNodes,
				excludedNodes
			};
		}
		if (inlineRestricted && sameAsSaved && editingRealm?.sovereignty) {
			const compliantNodes: string[] = [];
			const excludedNodes: string[] = [];
			for (const node of edges) {
				if (nodeMatchesPolicy(node, editingRealm.sovereignty)) compliantNodes.push(node.id);
				else excludedNodes.push(node.id);
			}
			return {
				label: 'Inline realm policy',
				compliantCount: compliantNodes.length,
				excludedCount: excludedNodes.length,
				compliantNodes,
				excludedNodes
			};
		}
		return null;
	});

	let residencySummary = $derived.by(() => {
		const sovLabel = compliancePreview
			? compliancePreview.label
			: formSovereigntyGroupId
				? sovereigntyGroups.find((g) => g.id === formSovereigntyGroupId)?.name || formSovereigntyGroupId
				: 'Unrestricted';
		const encLabel = formEncryptUsersAtRest
			? `Encrypted (DEK v${editingRealm?.dek_version || 1})`
			: 'Plaintext';
		return `${sovLabel} · ${encLabel}`;
	});

	function sovereigntyBadgeLabelFor(realm: HaloRealmDTO): string {
		if (realm.effective_sovereignty?.group_name) return realm.effective_sovereignty.group_name;
		if (realm.sovereignty_group_id) {
			return (
				sovereigntyGroups.find((g) => g.id === realm.sovereignty_group_id)?.name ||
				realm.sovereignty_group_id
			);
		}
		if (
			realm.effective_sovereignty?.restricted ||
			(realm.sovereignty?.mode && realm.sovereignty.mode !== 'unrestricted')
		) {
			return 'Sovereignty';
		}
		return '';
	}

	let needsEmailWarning = $derived(
		!formEmailProviderId && (formMethodMagicLink || formEmailMode === 'required_verified')
	);

	let rows = $derived(realms as RealmRow[]);

	const columns: ColumnDef<RealmRow>[] = [
		{
			key: 'display_name',
			label: 'Realm',
			sortable: true,
			sortValue: (r) => `${r.display_name || ''} ${r.id || ''}`.toLowerCase()
		},
		{
			key: 'sso',
			label: 'SSO Scope',
			hideOnMobile: true
		},
		{
			key: 'methods',
			label: 'Sign-In Methods',
			hideOnMobile: true
		},
		{
			key: 'onboarding',
			label: 'Signup & Email'
		},
		{
			key: 'bound',
			label: 'Sites',
			align: 'center'
		},
		{
			key: 'actions',
			label: 'Actions',
			align: 'right'
		}
	];

	function buildInitialFieldPolicies(existing?: HaloProfileFieldPolicyDTO[]): HaloProfileFieldPolicyDTO[] {
		const map = new Map((existing ?? []).map((p) => [p.field_name, p]));
		return BUILTIN_PROFILE_FIELDS.map((f) => {
			const prev = map.get(f.name);
			return {
				field_name: f.name,
				requirement: prev?.requirement ?? (f.name === 'display_name' ? 'optional' : 'hidden'),
				user_editable: prev?.user_editable ?? true,
				include_in_jwt: prev?.include_in_jwt ?? f.name === 'display_name'
			};
		});
	}

	function openCreate() {
		editingRealm = null;
		formError = '';
		const def = defaultAuthPolicy();
		formId = '';
		formDisplayName = '';
		formCookieDomain = '';
		formRpId = '';
		formRpName = '';
		formDefaultReturnUrl = '';
		formMethodPassword = true;
		formMethodPasskey = true;
		formMethodMagicLink = false;
		formMethodTotp = true;
		formAllowDeviceApproval = !def.disable_device_approval;
		formMfaPolicy = def.mfa_policy;
		formRegistrationMode = def.registration_mode;
		formEmailMode = def.email_mode;
		formEmailProviderId = emailProviders[0]?.id ?? '';
		formFieldPolicies = buildInitialFieldPolicies(def.field_policies);
		formCustomFields = [];
		formRequireFormGate = def.require_form_gate;
		formCheckBreached = def.check_breached_passwords;
		formPowDifficulty = def.pow_difficulty;
		formPwMinLength = 12;
		formPwMinStrength = 0;
		formPwMinCharClasses = 0;
		formPwMinCharsPerClass = 1;
		formPwRequiredClasses = [];
		formPwComboMode = 'and';
		formPwCheckHibp = false;
		formPwHibpMinCount = 1;
		formPwRejectUserContext = false;
		formCookieName = '';
		formSessionTtlDays = 14;
		formJwtAlg = 'ES256';
		formJwtTtlSeconds = 300;
		formJwtHeaderName = 'X-Halo-JWT';
		formJwtIssuer = '';
		formJwtAudience = '';
		formResetTtlMin = def.reset_token_ttl_minutes;
		formInviteTtlHours = def.invite_token_ttl_hours;
		formMagicTtlMin = def.magic_token_ttl_minutes;
		formVerifyTtlHours = def.verify_token_ttl_hours;
		formSovereigntyGroupId = '';
		formEncryptUsersAtRest = false;
		formRealmAdminRoles = [];
		formRealmOwnerRoles = [];
		fieldsSectionOpen = false;
		securitySectionOpen = false;
		residencySectionOpen = false;
		delegatedSectionOpen = false;
		sessionsSectionOpen = false;
		slideOpen = true;
	}

	function openEdit(realm: HaloRealmDTO) {
		editingRealm = realm;
		formError = '';
		const pol = realm.auth_policy ?? defaultAuthPolicy();
		const methods = new Set(
			pol.allowed_login_methods?.length
				? pol.allowed_login_methods
				: ['password', 'passkey', 'totp']
		);
		formId = realm.id;
		formDisplayName = realm.display_name || '';
		formCookieDomain = realm.cookie_domain || '';
		formRpId = realm.rp_id || '';
		formRpName = realm.rp_name || '';
		formDefaultReturnUrl = realm.default_return_url || '';
		formMethodPassword = methods.has('password');
		formMethodPasskey = methods.has('passkey');
		formMethodMagicLink = methods.has('magic_link');
		formMethodTotp = methods.has('totp');
		formAllowDeviceApproval = !pol.disable_device_approval;
		formMfaPolicy = (pol.mfa_policy as HaloMFAPolicy) || 'optional';
		formRegistrationMode = (pol.registration_mode as HaloRegistrationMode) || 'invite_only';
		formEmailMode = (pol.email_mode as HaloEmailMode) || 'required_verified';
		formEmailProviderId = realm.email_provider_id || '';
		formFieldPolicies = buildInitialFieldPolicies(pol.field_policies);
		formCustomFields = (pol.custom_fields ?? []).map((cf) => ({
			_id: nextCustomFieldId++,
			key: cf.key,
			label: cf.label,
			field_type: (cf.field_type as HaloCustomFieldType) || 'text',
			optionsText: (cf.options ?? []).join(', '),
			requirement: (cf.requirement as HaloFieldRequirement) || 'optional',
			user_editable: Boolean(cf.user_editable),
			include_in_jwt: Boolean(cf.include_in_jwt)
		}));
		formRequireFormGate = Boolean(pol.require_form_gate);
		formCheckBreached = Boolean(pol.check_breached_passwords);
		formPowDifficulty = pol.pow_difficulty ?? 0;
		const pwp = pol.password_policy;
		formPwMinLength = pwp?.min_length && pwp.min_length >= 6 ? pwp.min_length : 12;
		formPwMinStrength = pwp?.min_strength ?? 0;
		formPwMinCharClasses = pwp?.min_char_classes ?? 0;
		formPwMinCharsPerClass = pwp?.min_chars_per_class && pwp.min_chars_per_class >= 1 ? pwp.min_chars_per_class : 1;
		formPwRequiredClasses = [...(pwp?.required_classes ?? [])];
		formPwComboMode = pwp?.combination_mode === 'or' ? 'or' : 'and';
		formPwCheckHibp = Boolean(pwp?.check_hibp);
		formPwHibpMinCount = pwp?.hibp_min_count && pwp.hibp_min_count >= 1 ? pwp.hibp_min_count : 1;
		formPwRejectUserContext = Boolean(pwp?.reject_user_context);
		formCookieName = realm.cookie_name || '';
		formSessionTtlDays = realm.session_ttl_days || 14;
		formJwtAlg =
			realm.jwt_algorithm === 'RS256' || realm.jwt_algorithm === 'EdDSA'
				? realm.jwt_algorithm
				: 'ES256';
		formJwtTtlSeconds = realm.jwt_ttl_seconds || 300;
		formJwtHeaderName = realm.jwt_header_name || 'X-Halo-JWT';
		formJwtIssuer = realm.jwt_issuer || '';
		formJwtAudience = realm.jwt_audience || '';
		formResetTtlMin = pol.reset_token_ttl_minutes || 30;
		formInviteTtlHours = pol.invite_token_ttl_hours || 72;
		formMagicTtlMin = pol.magic_token_ttl_minutes || 15;
		formVerifyTtlHours = pol.verify_token_ttl_hours || 24;
		formSovereigntyGroupId = realm.sovereignty_group_id || '';
		formEncryptUsersAtRest = Boolean(realm.encrypt_users_at_rest);
		formRealmAdminRoles = [...(realm.realm_admin_roles ?? [])];
		formRealmOwnerRoles = [...(realm.realm_owner_roles ?? [])];
		fieldsSectionOpen = formCustomFields.length > 0;
		securitySectionOpen = false;
		residencySectionOpen = Boolean(
			realm.sovereignty_group_id ||
				(realm.sovereignty?.mode && realm.sovereignty.mode !== 'unrestricted') ||
				realm.encrypt_users_at_rest
		);
		delegatedSectionOpen = Boolean(
			(realm.realm_admin_roles?.length ?? 0) > 0 || (realm.realm_owner_roles?.length ?? 0) > 0
		);
		sessionsSectionOpen = false;
		slideOpen = true;
	}

	function addCustomField() {
		formCustomFields = [
			...formCustomFields,
			{
				_id: nextCustomFieldId++,
				key: '',
				label: '',
				field_type: 'text',
				optionsText: '',
				requirement: 'optional',
				user_editable: true,
				include_in_jwt: false
			}
		];
	}

	function removeCustomField(id: number) {
		formCustomFields = formCustomFields.filter((f) => f._id !== id);
	}

	function boundSitesFor(realm: HaloRealmDTO): string[] {
		return boundDomainsByRealm[realm.id] ?? realm.bound_domains ?? [];
	}

	async function handleSave(e: SubmitEvent) {
		e.preventDefault();
		formError = '';

		const cleanId = formId.trim().toLowerCase();
		const cleanName = formDisplayName.trim();
		if (!editingRealm) {
			if (!cleanId || !/^[a-z0-9][a-z0-9._-]{0,62}$/.test(cleanId)) {
				formError = 'Realm ID must be a lowercase slug (letters, digits, dots, underscores, or hyphens).';
				return;
			}
		}
		if (!cleanName) {
			formError = 'Display Name is required.';
			return;
		}

		const methods: HaloLoginMethod[] = [];
		if (formMethodPassword) methods.push('password');
		if (formMethodPasskey) methods.push('passkey');
		if (formMethodMagicLink) methods.push('magic_link');
		if (formMethodTotp) methods.push('totp');
		if (!formMethodPassword && !formMethodPasskey && !formMethodMagicLink) {
			formError = 'Enable at least one primary sign-in method (Password, Passkey, or Magic Link).';
			return;
		}

		const customFields = [];
		for (const cf of formCustomFields) {
			const k = cf.key.trim();
			const l = cf.label.trim();
			if (!k && !l) continue;
			if (!k || !l) {
				formError = 'Every custom field needs both a key and a display label.';
				return;
			}
			customFields.push({
				key: k,
				label: l,
				field_type: cf.field_type,
				options:
					cf.field_type === 'select'
						? cf.optionsText
								.split(',')
								.map((s) => s.trim())
								.filter(Boolean)
						: [],
				requirement: cf.requirement,
				user_editable: cf.user_editable,
				include_in_jwt: cf.include_in_jwt
			});
		}

		const pwMinLen = Number(formPwMinLength);
		if (!Number.isFinite(pwMinLen) || pwMinLen < 6 || pwMinLen > 64) {
			formError = 'Minimum password length must be between 6 and 64 characters.';
			return;
		}
		const pwPerClass = Math.min(8, Math.max(1, Number(formPwMinCharsPerClass) || 1));
		const pwHibpCount = Math.max(1, Number(formPwHibpMinCount) || 1);

		const payload: HaloRealmRequest = {
			display_name: cleanName,
			rp_id: formRpId.trim(),
			rp_name: formRpName.trim() || cleanName,
			cookie_domain: formCookieDomain.trim(),
			cookie_name: formCookieName.trim(),
			session_ttl_days: Math.max(1, Number(formSessionTtlDays) || 14),
			jwt_algorithm: formJwtAlg,
			jwt_ttl_seconds: Math.max(30, Number(formJwtTtlSeconds) || 300),
			jwt_header_name: formJwtHeaderName.trim() || 'X-Halo-JWT',
			jwt_issuer: formJwtIssuer.trim(),
			jwt_audience: formJwtAudience.trim(),
			email_provider_id: formEmailProviderId,
			default_return_url: formDefaultReturnUrl.trim(),
			sovereignty_group_id: formSovereigntyGroupId,
			encrypt_users_at_rest: formEncryptUsersAtRest,
			realm_admin_roles: [...formRealmAdminRoles],
			realm_owner_roles: [...formRealmOwnerRoles],
			auth_policy: {
				registration_mode: formRegistrationMode,
				email_mode: formEmailMode,
				allowed_login_methods: methods,
				mfa_policy: formMfaPolicy,
				check_breached_passwords: formCheckBreached,
				disable_device_approval: !formAllowDeviceApproval,
				password_policy: {
					min_length: Math.round(pwMinLen),
					min_strength: Math.min(4, Math.max(0, Number(formPwMinStrength) || 0)),
					min_char_classes: Math.min(4, Math.max(0, Number(formPwMinCharClasses) || 0)),
					min_chars_per_class: pwPerClass,
					required_classes: [...formPwRequiredClasses],
					combination_mode: formPwComboMode,
					check_hibp: formPwCheckHibp,
					hibp_min_count: pwHibpCount,
					reject_user_context: formPwRejectUserContext
				},
				require_form_gate: formRequireFormGate,
				pow_difficulty: Math.min(32, Math.max(0, Number(formPowDifficulty) || 0)),
				reset_token_ttl_minutes: Math.max(5, Number(formResetTtlMin) || 30),
				invite_token_ttl_hours: Math.max(1, Number(formInviteTtlHours) || 72),
				magic_token_ttl_minutes: Math.max(5, Number(formMagicTtlMin) || 15),
				verify_token_ttl_hours: Math.max(1, Number(formVerifyTtlHours) || 24),
				field_policies: formFieldPolicies,
				custom_fields: customFields
			}
		};

		if (!editingRealm) {
			payload.id = cleanId;
		} else {
			if (editingRealm.theme) payload.theme = editingRealm.theme;
			if (editingRealm.sovereignty) payload.sovereignty = editingRealm.sovereignty;
			if (editingRealm.role_definitions) payload.role_definitions = editingRealm.role_definitions;
			if (editingRealm.group_definitions) payload.group_definitions = editingRealm.group_definitions;
		}

		saving = true;
		try {
			if (editingRealm) {
				await api.put(`/api/v1/halo/realms/${enc(editingRealm.id)}`, payload);
				toastStore.success(`Updated realm "${cleanName}".`);
			} else {
				await api.post('/api/v1/halo/realms', payload);
				toastStore.success(`Created realm "${cleanName}" with fresh signing keys.`);
			}
			slideOpen = false;
			await onRefresh();
		} catch (err) {
			formError = err instanceof ApiError ? err.message : 'Failed to save realm';
		} finally {
			saving = false;
		}
	}

	async function handleRotateDek() {
		if (!editingRealm) return;
		const ok = await confirmStore.ask({
			title: `Rotate Encryption Key (DEK) for "${editingRealm.display_name}"?`,
			message:
				'Generates a new AES-256-GCM data encryption key version and re-encrypts realm user and token records at rest.',
			confirmLabel: 'Rotate DEK',
			danger: true
		});
		if (!ok) return;

		rotatingDek = true;
		try {
			const res = await api.post<{ dek_version?: number }>(
				`/api/v1/halo/realms/${enc(editingRealm.id)}/dek/rotate`,
				{}
			);
			const nextVer = res?.dek_version ?? (editingRealm.dek_version || 1) + 1;
			editingRealm = { ...editingRealm, dek_version: nextVer };
			toastStore.success(`Rotated DEK for "${editingRealm.display_name}" to v${nextVer}.`);
			await onRefresh();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to rotate DEK');
		} finally {
			rotatingDek = false;
		}
	}

	async function handleDelete(realm: HaloRealmDTO) {
		const sites = boundSitesFor(realm);
		const ok = await confirmStore.ask({
			title: `Delete Realm "${realm.display_name}"?`,
			message:
				sites.length > 0
					? `This realm is currently attached to ${sites.length} site(s): ${sites.join(', ')}. Deleting it will break sign-in on those sites until detached.`
					: `Permanently removes realm "${realm.id}" and its signing keys. This cannot be undone.`,
			confirmLabel: 'Delete Realm',
			danger: true
		});
		if (!ok) return;

		busyId = realm.id;
		try {
			await api.del(`/api/v1/halo/realms/${enc(realm.id)}`);
			toastStore.success(`Deleted realm "${realm.display_name}".`);
			await onRefresh();
		} catch (err) {
			toastStore.error(err instanceof ApiError ? err.message : 'Failed to delete realm');
		} finally {
			busyId = null;
		}
	}

	function labelForRegistration(mode?: string): string {
		if (mode === 'open') return 'Open Signup';
		if (mode === 'closed') return 'Closed';
		return 'Invite Only';
	}

	function labelForEmailMode(mode?: string): string {
		if (mode === 'required_verified') return 'Email Verified';
		if (mode === 'required_unverified') return 'Email Required';
		if (mode === 'optional') return 'Email Optional';
		if (mode === 'none') return 'No Email';
		return 'Email Verified';
	}

	let fieldPolicySummary = $derived.by(() => {
		const active = formFieldPolicies.filter((f) => f.requirement !== 'hidden').length;
		return `${active} built-in · ${formCustomFields.length} custom`;
	});

	function applyPwPreset(preset: PwPreset) {
		formPwMinLength = preset.min_length;
		formPwMinStrength = preset.min_strength;
		formPwMinCharClasses = preset.min_char_classes;
		formPwMinCharsPerClass = preset.min_chars_per_class;
		formPwRequiredClasses = [...preset.required_classes];
		formPwComboMode = preset.combination_mode;
		formCheckBreached = preset.check_breached_passwords;
		formPwCheckHibp = preset.check_hibp;
		formPwHibpMinCount = preset.hibp_min_count;
		formPwRejectUserContext = preset.reject_user_context;
	}

	let pwClassRulesActive = $derived(formPwMinCharClasses > 0 || formPwRequiredClasses.length > 0);
	let pwEffectiveClassCount = $derived(Math.max(formPwMinCharClasses, formPwRequiredClasses.length));
	let pwPerClassVal = $derived(Math.max(1, Number(formPwMinCharsPerClass) || 1));
	let pwMinLenVal = $derived(Math.max(6, Number(formPwMinLength) || 12));
	let pwClassFloor = $derived(pwEffectiveClassCount * pwPerClassVal);
	let pwShowComboRule = $derived(formPwMinStrength > 0 && pwClassRulesActive);
	let pwShowShortWarning = $derived(Number(formPwMinLength) >= 6 && Number(formPwMinLength) <= 7);
	let pwShowFloorNote = $derived(
		pwClassRulesActive && pwClassFloor > pwMinLenVal && formPwComboMode !== 'or'
	);

	let activePwPresetId = $derived.by(() => {
		const match = PW_PRESETS.find(
			(p) =>
				p.min_length === Number(formPwMinLength) &&
				p.min_strength === formPwMinStrength &&
				p.min_char_classes === formPwMinCharClasses &&
				(!pwClassRulesActive || p.min_chars_per_class === pwPerClassVal) &&
				p.required_classes.length === formPwRequiredClasses.length &&
				p.combination_mode === formPwComboMode &&
				p.check_breached_passwords === formCheckBreached &&
				p.check_hibp === formPwCheckHibp &&
				(!formPwCheckHibp || p.hibp_min_count === (Number(formPwHibpMinCount) || 1)) &&
				p.reject_user_context === formPwRejectUserContext
		);
		return match?.id ?? '';
	});

	let pwSummarySentence = $derived.by(() => {
		const breachParts: string[] = [];
		if (formCheckBreached) breachParts.push('offline list');
		if (formPwCheckHibp) breachParts.push('HIBP');
		let base = `Users must choose a password of at least ${pwMinLenVal} characters`;
		if (breachParts.length > 0) {
			base += ` not found in known breaches (${breachParts.join(' + ')})`;
		}
		if (formPwRejectUserContext) {
			base += breachParts.length > 0 ? ' and not containing their account info' : ' without their account info';
		}
		base += '.';

		const parts: string[] = [];
		if (pwClassRulesActive) {
			const classLabelMap: Record<HaloPasswordCharClass, string> = {
				upper: 'uppercase',
				lower: 'lowercase',
				digit: 'digits',
				special: 'special characters'
			};
			const countText =
				formPwMinCharClasses > 0
					? `${formPwMinCharClasses} of 4 classes`
					: `${formPwRequiredClasses.length} required class${formPwRequiredClasses.length === 1 ? '' : 'es'}`;
			let cls = `include at least ${pwPerClassVal} character${pwPerClassVal === 1 ? '' : 's'} from ${countText}`;
			if (formPwRequiredClasses.length > 0 && formPwMinCharClasses > 0) {
				cls += ` (including ${formPwRequiredClasses.map((c) => classLabelMap[c]).join(', ')})`;
			} else if (formPwRequiredClasses.length > 0) {
				cls = `include at least ${pwPerClassVal} character${pwPerClassVal === 1 ? '' : 's'} from ${formPwRequiredClasses.map((c) => classLabelMap[c]).join(', ')}`;
			}
			parts.push(cls);
		}
		if (formPwMinStrength > 0) {
			parts.push(`reach ${PW_STRENGTH_NAMES[formPwMinStrength]} (${formPwMinStrength}/4) quality`);
		}
		if (parts.length === 0) return base;
		if (parts.length === 1) return `${base} Must ${parts[0]}.`;
		const joiner = formPwComboMode === 'or' ? ' OR ' : ' AND ';
		return `${base} Must ${parts[0]}${joiner}${parts[1]}.`;
	});

	let securitySummary = $derived.by(() => {
		const parts: string[] = [`Min ${pwMinLenVal}ch`];
		if (formPwMinStrength > 0) {
			parts.push(`${PW_STRENGTH_NAMES[formPwMinStrength]} (${formPwMinStrength}/4)`);
		}
		if (formPwCheckHibp) parts.push('HIBP');
		else if (formCheckBreached) parts.push('Breach Check');
		if (formRequireFormGate) parts.push('Form Gate');
		if (formPowDifficulty > 0) parts.push(`PoW ${formPowDifficulty}`);
		return parts.join(' · ');
	});

	let sessionsSummary = $derived(
		`${formSessionTtlDays}d session · ${formJwtAlg} (${formJwtTtlSeconds}s)`
	);
</script>

<DataTable
	{rows}
	{columns}
	rowKey={(r) => r.id}
	searchText={(r) => `${r.id} ${r.display_name} ${r.cookie_domain ?? ''} ${r.rp_id ?? ''}`}
	searchPlaceholder="Search realms by name, ID, or cookie domain…"
	defaultSort="display_name"
	{loading}
	emptyTitle="No identity realms yet"
	emptyDescription="Create a realm to enable passkeys, MFA, SSO across subdomains, and signed identity headers for your sites."
>
	{#snippet emptyAction()}
		<button type="button" class="btn btn-primary rounded-[3px]!" onclick={openCreate}>
			<Plus class="h-4 w-4" />
			Create Realm
		</button>
	{/snippet}

	{#snippet rowSnippet(row)}
		{@const sites = boundSitesFor(row)}
		{@const methods = row.auth_policy?.allowed_login_methods?.length
			? row.auth_policy.allowed_login_methods
			: ['password', 'passkey', 'totp']}
		{@const sovLabel = sovereigntyBadgeLabelFor(row)}
		<td class="px-4 py-3">
			<div class="font-medium" style="color: var(--text-primary);">{row.display_name}</div>
			<div class="font-mono text-xs" style="color: var(--text-muted);">{row.id}</div>
		</td>
		<td class="hidden px-4 py-3 md:table-cell">
			<div class="font-mono text-xs" style="color: var(--text-primary);">
				{row.cookie_domain || 'Host-only'}
			</div>
			{#if row.rp_id}
				<div class="font-mono text-[11px]" style="color: var(--text-muted);">
					RP: {row.rp_id}
				</div>
			{/if}
			{#if sovLabel || row.encrypt_users_at_rest || (row.realm_admin_roles?.length ?? 0) > 0 || (row.realm_owner_roles?.length ?? 0) > 0}
				<div class="mt-1 flex flex-wrap gap-1">
					{#if sovLabel}
						<span
							class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[10px] font-medium"
							style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
						>
							{sovLabel}
						</span>
					{/if}
					{#if row.encrypt_users_at_rest}
						<span
							class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 font-mono text-[10px] font-medium"
							style="background: var(--success-bg); border-color: var(--success-text); color: var(--success-text);"
						>
							Encrypted · DEK v{row.dek_version || 1}
						</span>
					{/if}
					{#if (row.realm_admin_roles?.length ?? 0) > 0 || (row.realm_owner_roles?.length ?? 0) > 0}
						<span
							class="inline-flex items-center rounded-[3px] border px-1.5 py-0.5 text-[10px] font-medium"
							style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
						>
							Delegated
						</span>
					{/if}
				</div>
			{/if}
		</td>
		<td class="hidden px-4 py-3 md:table-cell">
			<div class="flex flex-wrap gap-1">
				{#each methods as m (m)}
					<Badge variant="neutral">{m === 'magic_link' ? 'Magic Link' : m === 'totp' ? 'TOTP' : m === 'passkey' ? 'Passkey' : 'Password'}</Badge>
				{/each}
				{#if row.auth_policy?.mfa_policy === 'required'}
					<Badge variant="primary">MFA Required</Badge>
				{/if}
			</div>
		</td>
		<td class="px-4 py-3">
			<div class="flex flex-wrap gap-1">
				<Badge variant={row.auth_policy?.registration_mode === 'open' ? 'success' : 'neutral'}>
					{labelForRegistration(row.auth_policy?.registration_mode)}
				</Badge>
				<Badge variant="neutral">{labelForEmailMode(row.auth_policy?.email_mode)}</Badge>
			</div>
		</td>
		<td class="px-4 py-3 text-center">
			<Badge variant={sites.length > 0 ? 'primary' : 'neutral'}>{sites.length}</Badge>
		</td>
		<td class="px-4 py-3 text-right">
			<div class="inline-flex items-center justify-end gap-1">
				<button
					type="button"
					class="btn btn-sm btn-ghost rounded-[3px]! px-2! py-1! text-xs"
					title="Edit realm"
					aria-label="Edit {row.display_name}"
					onclick={() => openEdit(row)}
				>
					<Pencil class="h-3.5 w-3.5" />
				</button>
				<button
					type="button"
					class="btn btn-sm btn-danger-ghost rounded-[3px]! px-2! py-1! text-xs"
					disabled={busyId === row.id}
					title="Delete realm"
					aria-label="Delete {row.display_name}"
					onclick={() => handleDelete(row)}
				>
					<Trash2 class="h-3.5 w-3.5" />
				</button>
			</div>
		</td>
	{/snippet}
</DataTable>

<SlideOver
	open={slideOpen}
	title={editingRealm ? `Edit Realm · ${editingRealm.display_name}` : 'Create Identity Realm'}
	subtitle={editingRealm
		? `Configure sign-in methods, profile fields, and session signing for "${editingRealm.id}".`
		: 'A realm defines users, sign-in rules, and SSO cookies shared by one or more sites.'}
	wide
	onClose={() => (slideOpen = false)}
>
	<form id="halo-realm-form" class="space-y-5" onsubmit={handleSave}>
		{#if formError}
			<div
				class="rounded-[5px] border px-3 py-2 text-xs"
				style="background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);"
				role="alert"
			>
				{formError}
			</div>
		{/if}

		<!-- Essentials -->
		<div class="space-y-4">
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="realm-id">Realm ID</label>
					<input
						id="realm-id"
						class="input rounded-[3px]! font-mono"
						placeholder="accounts"
						required
						disabled={Boolean(editingRealm)}
						bind:value={formId}
					/>
					<p class="field-hint">
						{editingRealm ? 'Immutable realm identifier.' : 'Short lowercase slug (e.g. accounts, staff).'}
					</p>
				</div>
				<div>
					<label class="label" for="realm-name">Display Name</label>
					<input
						id="realm-name"
						class="input rounded-[3px]!"
						placeholder="Example Accounts"
						required
						bind:value={formDisplayName}
					/>
				</div>
			</div>

			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="realm-cookie-domain">SSO Cookie Domain</label>
					<input
						id="realm-cookie-domain"
						class="input rounded-[3px]! font-mono"
						placeholder=".example.com"
						bind:value={formCookieDomain}
					/>
					<p class="field-hint">Leave blank for host-only cookies; set .example.com for subdomain SSO.</p>
				</div>
				<div>
					<label class="label" for="realm-rp-id">WebAuthn RP ID</label>
					<input
						id="realm-rp-id"
						class="input rounded-[3px]! font-mono"
						placeholder="example.com"
						bind:value={formRpId}
					/>
					<p class="field-hint">Registrable domain shared by passkeys (e.g. example.com).</p>
				</div>
			</div>

			<div>
				<label class="label" for="realm-default-return-url">Default Return URL</label>
				<input
					id="realm-default-return-url"
					type="url"
					class="input rounded-[3px]! font-mono"
					placeholder="https://app.example.com/admin"
					bind:value={formDefaultReturnUrl}
				/>
				<p class="field-hint">
					Users land here after accepting an invite or signing in directly, and it powers the “Back to app” link on Account and Admin pages.
				</p>
			</div>

			<!-- Login Methods -->
			<div class="space-y-2.5 rounded-[5px] border p-3.5" style="border-color: var(--border);">
				<div class="text-xs font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
					Allowed Sign-In Methods
				</div>
				<div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
					<ToggleSwitch
						id="realm-m-pw"
						compact
						label={LOGIN_METHOD_LABELS.password.label}
						description={LOGIN_METHOD_LABELS.password.desc}
						bind:checked={formMethodPassword}
					/>
					<ToggleSwitch
						id="realm-m-pk"
						compact
						label={LOGIN_METHOD_LABELS.passkey.label}
						description={LOGIN_METHOD_LABELS.passkey.desc}
						bind:checked={formMethodPasskey}
					/>
					<ToggleSwitch
						id="realm-m-ml"
						compact
						label={LOGIN_METHOD_LABELS.magic_link.label}
						description={LOGIN_METHOD_LABELS.magic_link.desc}
						bind:checked={formMethodMagicLink}
					/>
					<ToggleSwitch
						id="realm-m-totp"
						compact
						label={LOGIN_METHOD_LABELS.totp.label}
						description={LOGIN_METHOD_LABELS.totp.desc}
						bind:checked={formMethodTotp}
					/>
				</div>
				<div class="border-t pt-2.5" style="border-color: var(--border);">
					<ToggleSwitch
						id="realm-device-approval"
						compact
						label="Allow cross-device approval (QR / link)"
						description="Let users sign in or approve security actions from another signed-in device using a QR code or link with number matching."
						bind:checked={formAllowDeviceApproval}
					/>
				</div>
			</div>

			<!-- MFA & Registration Segmented Controls -->
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<span class="label">MFA Policy</span>
					<div
						class="grid grid-cols-3 gap-1 rounded-[3px] border p-1"
						style="background: var(--bg-surface); border-color: var(--border);"
						role="group"
						aria-label="MFA policy"
					>
						{#each MFA_POLICIES as opt (opt.value)}
							<button
								type="button"
								class="rounded-[3px] px-2 py-1.5 text-xs font-medium transition-colors"
								style={formMfaPolicy === opt.value
									? 'background: var(--accent); color: var(--on-accent);'
									: 'color: var(--text-secondary);'}
								aria-pressed={formMfaPolicy === opt.value}
								onclick={() => (formMfaPolicy = opt.value)}
							>
								{opt.label}
							</button>
						{/each}
					</div>
				</div>

				<div>
					<span class="label">Registration Mode</span>
					<div
						class="grid grid-cols-3 gap-1 rounded-[3px] border p-1"
						style="background: var(--bg-surface); border-color: var(--border);"
						role="group"
						aria-label="Registration mode"
					>
						{#each REGISTRATION_MODES as opt (opt.value)}
							<button
								type="button"
								class="rounded-[3px] px-2 py-1.5 text-xs font-medium transition-colors"
								style={formRegistrationMode === opt.value
									? 'background: var(--accent); color: var(--on-accent);'
									: 'color: var(--text-secondary);'}
								aria-pressed={formRegistrationMode === opt.value}
								onclick={() => (formRegistrationMode = opt.value)}
							>
								{opt.label}
							</button>
						{/each}
					</div>
				</div>
			</div>

			<!-- Email Policy & Email Provider -->
			<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
				<div>
					<label class="label" for="realm-email-mode">Email Policy</label>
					<FilterableSelect
						id="realm-email-mode"
						value={formEmailMode}
						options={EMAIL_MODE_OPTIONS}
						onchange={(v) => (formEmailMode = (v as HaloEmailMode) || 'required_verified')}
					/>
				</div>
				<div>
					<label class="label" for="realm-email-provider">Email Provider</label>
					<FilterableSelect
						id="realm-email-provider"
						value={formEmailProviderId}
						options={emailProviderOptions}
						onchange={(v) => (formEmailProviderId = v)}
					/>
				</div>
			</div>

			{#if needsEmailWarning}
				<div
					class="flex items-start gap-2 rounded-[5px] border px-3 py-2 text-xs"
					style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
					role="alert"
				>
					<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
					<span>
						Attach an Email Provider to send verification emails and magic links (configure one under the
						<strong>Email Providers</strong> tab).
					</span>
				</div>
			{/if}
		</div>

		<!-- Collapsed 1: Profile Fields & Custom Attributes -->
		<CollapsibleSection
			title="Profile Fields & Custom Attributes"
			subtitle="Choose which user profile fields appear at signup, can be edited on /.edge/account, and are embedded in X-Halo-JWT."
			summary={fieldPolicySummary}
			bind:open={fieldsSectionOpen}
		>
			<div class="space-y-4">
				<div class="overflow-x-auto rounded-[5px] border" style="border-color: var(--border);">
					<table class="w-full border-collapse text-left text-xs">
						<thead>
							<tr
								class="border-b uppercase tracking-wider"
								style="background: var(--bg-raised); border-color: var(--border); color: var(--text-muted);"
							>
								<th class="px-3 py-2">Field</th>
								<th class="px-3 py-2">Requirement</th>
								<th class="px-3 py-2 text-center">Editable</th>
								<th class="px-3 py-2 text-center">In JWT</th>
							</tr>
						</thead>
						<tbody class="divide-y" style="border-color: var(--border);">
							{#each formFieldPolicies as fp (fp.field_name)}
								{@const meta = BUILTIN_PROFILE_FIELDS.find((b) => b.name === fp.field_name)}
								<tr>
									<td class="px-3 py-2">
										<div class="font-medium" style="color: var(--text-primary);">
											{meta?.label ?? fp.field_name}
										</div>
										<div class="font-mono text-[11px]" style="color: var(--text-muted);">
											{fp.field_name}
										</div>
									</td>
									<td class="px-3 py-2">
										<div
											class="inline-grid grid-cols-3 gap-0.5 rounded-[3px] border p-0.5"
											style="background: var(--bg-surface); border-color: var(--border);"
										>
											{#each REQUIREMENTS as req (req.value)}
												<button
													type="button"
													class="rounded-[3px] px-2 py-1 text-[11px] font-medium"
													style={fp.requirement === req.value
														? 'background: var(--accent); color: var(--on-accent);'
														: 'color: var(--text-secondary);'}
													onclick={() => (fp.requirement = req.value)}
												>
													{req.label}
												</button>
											{/each}
										</div>
									</td>
									<td class="px-3 py-2 text-center">
										<div class="inline-flex justify-center">
											<ToggleSwitch
												compact
												label=""
												ariaLabel="Allow users to edit {meta?.label ?? fp.field_name}"
												disabled={fp.requirement === 'hidden'}
												bind:checked={fp.user_editable}
											/>
										</div>
									</td>
									<td class="px-3 py-2 text-center">
										<div class="inline-flex justify-center">
											<ToggleSwitch
												compact
												label=""
												ariaLabel="Include {meta?.label ?? fp.field_name} in JWT"
												disabled={fp.requirement === 'hidden'}
												bind:checked={fp.include_in_jwt}
											/>
										</div>
									</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>

				<!-- Custom Fields -->
				<div class="space-y-2 border-t pt-3" style="border-color: var(--border);">
					<div class="flex items-center justify-between gap-2">
						<span class="text-xs font-semibold" style="color: var(--text-primary);">
							Custom Attributes ({formCustomFields.length})
						</span>
						<button type="button" class="btn btn-sm btn-secondary rounded-[3px]! px-2! py-1! text-xs" onclick={addCustomField}>
							<Plus class="h-3.5 w-3.5" />
							Add Field
						</button>
					</div>

					{#if formCustomFields.length === 0}
						<p class="text-xs" style="color: var(--text-muted);">
							No custom attributes defined. Add extra fields like organization or handle as needed.
						</p>
					{:else}
						<div class="space-y-3">
							{#each formCustomFields as cf (cf._id)}
								<div
									class="space-y-2.5 rounded-[5px] border p-3"
									style="background: var(--bg-surface); border-color: var(--border);"
								>
									<div class="grid grid-cols-1 gap-2 sm:grid-cols-3">
										<input
											aria-label="Custom field key"
											class="input rounded-[3px]! font-mono text-xs"
											placeholder="key (e.g. handle)"
											bind:value={cf.key}
										/>
										<input
											aria-label="Custom field label"
											class="input rounded-[3px]! text-xs"
											placeholder="Label (e.g. Handle)"
											bind:value={cf.label}
										/>
										<FilterableSelect
											size="sm"
											value={cf.field_type}
											options={CUSTOM_FIELD_TYPE_OPTIONS}
											onchange={(v) => {
												cf.field_type = (v as HaloCustomFieldType) || 'text';
												if (cf.field_type !== 'select') cf.optionsText = '';
											}}
										/>
									</div>
									{#if cf.field_type === 'select'}
										<input
											aria-label="Choice list options"
											class="input rounded-[3px]! text-xs"
											placeholder="Comma-separated choices (e.g. Personal, Team, Enterprise)"
											bind:value={cf.optionsText}
										/>
									{/if}
									<div class="flex flex-wrap items-center justify-between gap-2">
										<div
											class="inline-grid grid-cols-3 gap-0.5 rounded-[3px] border p-0.5"
											style="background: var(--bg-raised); border-color: var(--border);"
										>
											{#each REQUIREMENTS as req (req.value)}
												<button
													type="button"
													class="rounded-[3px] px-2 py-1 text-[11px] font-medium"
													style={cf.requirement === req.value
														? 'background: var(--accent); color: var(--on-accent);'
														: 'color: var(--text-secondary);'}
													onclick={() => (cf.requirement = req.value)}
												>
													{req.label}
												</button>
											{/each}
										</div>
										<div class="flex items-center gap-3">
											<ToggleSwitch compact label="Editable" bind:checked={cf.user_editable} />
											<ToggleSwitch compact label="In JWT" bind:checked={cf.include_in_jwt} />
											<button
												type="button"
												class="btn btn-sm btn-danger-ghost rounded-[3px]! px-2! py-1! text-xs"
												aria-label="Remove custom field"
												onclick={() => removeCustomField(cf._id)}
											>
												<Trash2 class="h-3.5 w-3.5" />
											</button>
										</div>
									</div>
								</div>
							{/each}
						</div>
					{/if}
				</div>
			</div>
		</CollapsibleSection>

		<!-- Collapsed 2: Anti-Bot & Password Security -->
		<CollapsibleSection
			title="Anti-Bot & Password Security"
			subtitle="Protect login, signup, and reset forms with Shield Form Gate, password quality scoring, and breach screening."
			summary={securitySummary}
			bind:open={securitySectionOpen}
		>
			<div class="space-y-4">
				<!-- 1. Anti-Bot Protection -->
				<div class="space-y-3">
					<div class="text-[11px] font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
						Anti-Bot Protection
					</div>
					<ToggleSwitch
						id="realm-form-gate"
						label="Require Shield Form Gate"
						description="Embeds invisible Proof-of-Work + dynamic honeypot on /.edge/login, /.edge/register, and /.edge/forgot."
						bind:checked={formRequireFormGate}
					/>
					<div>
						<label class="label" for="realm-pow">Auth Form PoW Difficulty (0 = inherit site)</label>
						<input
							id="realm-pow"
							type="number"
							min="0"
							max="32"
							class="input rounded-[3px]! font-mono"
							bind:value={formPowDifficulty}
						/>
					</div>
				</div>

				<!-- 2. Password Policy -->
				<div class="space-y-4 border-t pt-4" style="border-color: var(--border);">
					<div class="flex flex-wrap items-center justify-between gap-2">
						<div class="text-[11px] font-semibold uppercase tracking-wider" style="color: var(--text-muted);">
							Password Policy
						</div>
						<div class="flex flex-wrap items-center gap-1.5" role="group" aria-label="Password policy presets">
							<span class="text-[11px]" style="color: var(--text-muted);">Presets</span>
							{#each PW_PRESETS as preset (preset.id)}
								<button
									type="button"
									class="btn btn-sm rounded-[3px]! px-2! py-1! text-xs {activePwPresetId === preset.id
										? 'btn-primary'
										: 'btn-secondary'}"
									aria-pressed={activePwPresetId === preset.id}
									onclick={() => applyPwPreset(preset)}
								>
									{preset.label}
								</button>
							{/each}
						</div>
					</div>

					<!-- Core Length & Quality Grid -->
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="realm-pw-min-len">Minimum Length</label>
							<input
								id="realm-pw-min-len"
								type="number"
								min="6"
								max="64"
								class="input rounded-[3px]! font-mono"
								bind:value={formPwMinLength}
							/>
							<p class="field-hint">6–64 characters (default 12).</p>
						</div>
						<div>
							<label class="label" for="realm-pw-strength">Minimum Quality Score</label>
							<FilterableSelect
								id="realm-pw-strength"
								value={String(formPwMinStrength)}
								options={PW_STRENGTH_OPTIONS}
								onchange={(v) => (formPwMinStrength = Math.min(4, Math.max(0, Number(v) || 0)))}
							/>
						</div>
					</div>

					{#if pwShowShortWarning}
						<div
							class="flex items-start gap-2 rounded-[5px] border px-3 py-2 text-xs"
							style="background: var(--warning-bg); border-color: var(--warning-text); color: var(--warning-text);"
							role="note"
						>
							<AlertTriangle class="mt-0.5 h-3.5 w-3.5 shrink-0" />
							<span>
								Passwords shorter than 8 characters are vulnerable to offline brute-force attacks. Recommended: 12+ characters.
							</span>
						</div>
					{/if}

					<!-- Character Class Mix -->
					<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
						<div>
							<label class="label" for="realm-pw-classes">Minimum Classes Required</label>
							<FilterableSelect
								id="realm-pw-classes"
								value={String(formPwMinCharClasses)}
								options={PW_MIN_CLASSES_OPTIONS}
								onchange={(v) => (formPwMinCharClasses = Math.min(4, Math.max(0, Number(v) || 0)))}
							/>
						</div>
						{#if pwClassRulesActive}
							<div>
								<label class="label" for="realm-pw-per-class">Min Characters per Class</label>
								<input
									id="realm-pw-per-class"
									type="number"
									min="1"
									max="8"
									class="input rounded-[3px]! font-mono"
									bind:value={formPwMinCharsPerClass}
								/>
							</div>
						{/if}
					</div>

					<div>
						<label class="label" for="realm-pw-req-classes">Required Classes (optional)</label>
						<FilterableMultiSelect
							id="realm-pw-req-classes"
							placeholder="Any classes (optional)"
							options={PW_CHAR_CLASS_OPTIONS}
							selected={formPwRequiredClasses}
							onchange={(v) =>
								(formPwRequiredClasses = v.filter(
									(c): c is HaloPasswordCharClass =>
										c === 'upper' || c === 'lower' || c === 'digit' || c === 'special'
								))}
						/>
					</div>

					{#if pwShowFloorNote}
						<div
							class="rounded-[5px] border px-3 py-2 text-xs"
							style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
							role="note"
						>
							Note: {pwEffectiveClassCount} classes × {pwPerClassVal} chars/class requires at least {pwClassFloor} characters (exceeds Minimum Length {pwMinLenVal}).
						</div>
					{/if}

					<!-- Combination Rule (only when both strength > 0 and class rules active) -->
					{#if pwShowComboRule}
						<div class="space-y-1.5">
							<span class="label mb-0!">Combination Rule</span>
							<div
								class="inline-grid grid-cols-2 gap-1 rounded-[5px] border p-1"
								style="background: var(--bg-surface); border-color: var(--border);"
								role="group"
								aria-label="Password quality and character class combination rule"
							>
								<button
									type="button"
									class="rounded-[3px] px-3 py-1.5 text-xs font-medium"
									style={formPwComboMode === 'and'
										? 'background: var(--accent); color: var(--on-accent);'
										: 'color: var(--text-secondary);'}
									aria-pressed={formPwComboMode === 'and'}
									onclick={() => (formPwComboMode = 'and')}
								>
									Require BOTH (AND)
								</button>
								<button
									type="button"
									class="rounded-[3px] px-3 py-1.5 text-xs font-medium"
									style={formPwComboMode === 'or'
										? 'background: var(--accent); color: var(--on-accent);'
										: 'color: var(--text-secondary);'}
									aria-pressed={formPwComboMode === 'or'}
									onclick={() => (formPwComboMode = 'or')}
								>
									Either passes (OR)
								</button>
							</div>
							<p class="field-hint">
								Minimum length and breach checks are always enforced regardless of AND/OR.
							</p>
						</div>
					{/if}

					<!-- Live Plain-English Policy Summary Callout -->
					<div
						class="rounded-[5px] border px-3 py-2.5 text-xs"
						style="background: var(--bg-raised); border-color: var(--border); color: var(--text-primary);"
						role="note"
					>
						{pwSummarySentence}
					</div>

					<!-- Breach & Context Screening Toggles -->
					<div
						class="space-y-3 rounded-[5px] border p-3"
						style="border-color: var(--border);"
					>
						<ToggleSwitch
							id="realm-breached"
							compact
							label="Check offline top-100K breached passwords"
							description="Blocks common leaked passwords locally with zero outbound network requests."
							bind:checked={formCheckBreached}
						/>
						<div class="space-y-2">
							<ToggleSwitch
								id="realm-hibp"
								compact
								label="Check Have I Been Pwned (HIBP k-anonymity)"
								description="Opt-in. Sends only the first 5 SHA-1 hash characters (with Add-Padding) to api.pwnedpasswords.com; fails open if unreachable so signups never break."
								bind:checked={formPwCheckHibp}
							/>
							{#if formPwCheckHibp}
								<div class="pl-12">
									<label class="label" for="realm-hibp-min">Minimum Breach Count</label>
									<input
										id="realm-hibp-min"
										type="number"
										min="1"
										class="input rounded-[3px]! w-32 font-mono"
										bind:value={formPwHibpMinCount}
									/>
									<p class="field-hint">
										Reject passwords seen in at least this many breaches (default 1).
									</p>
								</div>
							{/if}
						</div>
						<ToggleSwitch
							id="realm-pw-context"
							compact
							label="Penalize username / email in password"
							description="Penalizes or rejects passwords containing the user's username, email, display name, or realm name."
							bind:checked={formPwRejectUserContext}
						/>
					</div>
				</div>
			</div>
		</CollapsibleSection>

		<!-- Collapsed 3: Data Residency & Encryption -->
		<CollapsibleSection
			title="Data Residency & Encryption"
			subtitle="Restrict which edge jurisdictions may authenticate users and seal realm PII at rest with a per-realm DEK."
			summary={residencySummary}
			bind:open={residencySectionOpen}
		>
			<div class="space-y-4">
				<div>
					<label class="label" for="realm-sov-group">Sovereignty Policy Group</label>
					<FilterableSelect
						id="realm-sov-group"
						value={formSovereigntyGroupId}
						options={sovereigntyGroupOptions}
						onchange={(v) => (formSovereigntyGroupId = v)}
					/>
					<p class="field-hint">
						Controls which edge jurisdictions may authenticate users or hold this realm's user encryption key (DEK).
					</p>
				</div>

				{#if compliancePreview}
					{@const zeroCompliant = compliancePreview.compliantCount === 0}
					<div
						class="space-y-1 rounded-[5px] border px-3 py-2.5 text-xs"
						style={zeroCompliant
							? 'background: var(--danger-bg); border-color: var(--danger-text); color: var(--danger-text);'
							: 'background: var(--bg-raised); border-color: var(--border); color: var(--text-primary);'}
						role="note"
						title={compliancePreview.compliantNodes.length > 0
							? `Compliant: ${compliancePreview.compliantNodes.join(', ')}${compliancePreview.excludedNodes.length > 0 ? ` | Excluded: ${compliancePreview.excludedNodes.join(', ')}` : ''}`
							: undefined}
					>
						<div class="flex flex-wrap items-center gap-2 font-semibold">
							{#if zeroCompliant}
								<AlertTriangle class="h-3.5 w-3.5 shrink-0" />
							{:else}
								<ShieldCheck class="h-3.5 w-3.5 shrink-0" style="color: var(--success-text);" />
							{/if}
							<span>
								{compliancePreview.compliantCount} compliant · {compliancePreview.excludedCount} excluded PoPs
							</span>
						</div>
						{#if compliancePreview.compliantNodes.length > 0 || compliancePreview.excludedNodes.length > 0}
							<div
								class="font-mono text-[11px]"
								style={zeroCompliant ? 'color: var(--danger-text);' : 'color: var(--text-muted);'}
							>
								{#if compliancePreview.compliantNodes.length > 0}
									<span>Allow: {compliancePreview.compliantNodes.join(', ')}</span>
								{/if}
								{#if compliancePreview.compliantNodes.length > 0 && compliancePreview.excludedNodes.length > 0}
									<span> · </span>
								{/if}
								{#if compliancePreview.excludedNodes.length > 0}
									<span>Exclude: {compliancePreview.excludedNodes.join(', ')}</span>
								{/if}
							</div>
						{/if}
					</div>
				{/if}

				<div class="rounded-[5px] border p-3" style="border-color: var(--border);">
					<ToggleSwitch
						id="realm-encrypt-users"
						compact
						label="Encrypt user & token PII at rest"
						description="Seals user records and tokens with a realm AES-256-GCM DEK distributed only to compliant PoPs over mTLS."
						bind:checked={formEncryptUsersAtRest}
					/>
				</div>

				{#if editingRealm?.encrypt_users_at_rest}
					<div
						class="flex flex-wrap items-center justify-between gap-2 rounded-[5px] border px-3 py-2.5"
						style="background: var(--bg-raised); border-color: var(--border);"
					>
						<div class="flex flex-wrap items-center gap-2">
							<span class="text-xs font-medium" style="color: var(--text-secondary);">
								Active encryption key:
							</span>
							<Badge variant="primary" mono>DEK v{editingRealm.dek_version || 1}</Badge>
						</div>
						<button
							type="button"
							class="btn btn-sm btn-secondary rounded-[3px]!"
							disabled={rotatingDek}
							onclick={handleRotateDek}
						>
							<RotateCw class="h-3.5 w-3.5 {rotatingDek ? 'animate-spin' : ''}" />
							{rotatingDek ? 'Rotating…' : 'Rotate DEK'}
						</button>
					</div>
				{/if}
			</div>
		</CollapsibleSection>

		<!-- Collapsed 4: Delegated Administration -->
		<CollapsibleSection
			title="Delegated Administration"
			subtitle="Grant realm users self-service user/invite management at /.edge/admin by role or per-user tier."
			summary={delegatedSummary}
			bind:open={delegatedSectionOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="realm-admin-roles">Realm Admin Roles</label>
						<FilterableMultiSelect
							id="realm-admin-roles"
							mono
							allowCustom
							placeholder="Select or type role slug…"
							options={delegatedRoleOptions}
							bind:selected={formRealmAdminRoles}
						/>
						<p class="field-hint">
							Users with any of these roles (or group-inherited) gain Admin access at /.edge/admin (manage members &amp; invites).
						</p>
					</div>
					<div>
						<label class="label" for="realm-owner-roles">Realm Owner Roles</label>
						<FilterableMultiSelect
							id="realm-owner-roles"
							mono
							allowCustom
							placeholder="Select or type role slug…"
							options={delegatedRoleOptions}
							bind:selected={formRealmOwnerRoles}
						/>
						<p class="field-hint">
							Users with any of these roles gain Owner access (can also promote/demote Admins &amp; manage other Owners).
						</p>
					</div>
				</div>

				<div
					class="rounded-[5px] border p-2.5 text-xs"
					style="background: var(--bg-raised); border-color: var(--border); color: var(--text-secondary);"
					role="note"
				>
					Hierarchy: <strong style="color: var(--text-primary);">member &lt; admin &lt; owner</strong>. Owners can manage all users including themselves — no lockout guard is enforced because a Flaron CDN administrator can always restore ownership here.
				</div>
			</div>
		</CollapsibleSection>

		<!-- Collapsed 5: Sessions, Tokens & JWT -->
		<CollapsibleSection
			title="Sessions, Tokens & JWT"
			subtitle="Session cookie lifetime, signed identity header settings, and token expirations."
			summary={sessionsSummary}
			bind:open={sessionsSectionOpen}
		>
			<div class="space-y-4">
				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="realm-cookie-name">Cookie Name</label>
						<input
							id="realm-cookie-name"
							class="input rounded-[3px]! font-mono"
							placeholder="__Host-flaron-halo"
							bind:value={formCookieName}
						/>
					</div>
					<div>
						<label class="label" for="realm-session-ttl">Session Lifetime (days)</label>
						<input
							id="realm-session-ttl"
							type="number"
							min="1"
							max="365"
							class="input rounded-[3px]! font-mono"
							bind:value={formSessionTtlDays}
						/>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
					<div>
						<label class="label" for="realm-jwt-alg">JWT Signing Algorithm</label>
						<FilterableSelect
							id="realm-jwt-alg"
							value={formJwtAlg}
							options={JWT_ALG_OPTIONS}
							onchange={(v) =>
								(formJwtAlg = v === 'RS256' || v === 'EdDSA' ? v : 'ES256')}
						/>
					</div>
					<div>
						<label class="label" for="realm-jwt-ttl">JWT Lifetime (seconds)</label>
						<input
							id="realm-jwt-ttl"
							type="number"
							min="30"
							max="86400"
							class="input rounded-[3px]! font-mono"
							bind:value={formJwtTtlSeconds}
						/>
					</div>
				</div>

				<div class="grid grid-cols-1 gap-4 sm:grid-cols-3">
					<div>
						<label class="label" for="realm-jwt-hdr">JWT Header Name</label>
						<input
							id="realm-jwt-hdr"
							class="input rounded-[3px]! font-mono text-xs"
							placeholder="X-Halo-JWT"
							bind:value={formJwtHeaderName}
						/>
					</div>
					<div>
						<label class="label" for="realm-jwt-iss">JWT Issuer</label>
						<input
							id="realm-jwt-iss"
							class="input rounded-[3px]! font-mono text-xs"
							placeholder="https://example.com"
							bind:value={formJwtIssuer}
						/>
					</div>
					<div>
						<label class="label" for="realm-jwt-aud">JWT Audience</label>
						<input
							id="realm-jwt-aud"
							class="input rounded-[3px]! font-mono text-xs"
							placeholder="example-app"
							bind:value={formJwtAudience}
						/>
					</div>
				</div>

				<div class="grid grid-cols-2 gap-3 sm:grid-cols-4">
					<div>
						<label class="label text-xs" for="realm-ttl-reset">Reset (min)</label>
						<input id="realm-ttl-reset" type="number" min="5" class="input rounded-[3px]! font-mono text-xs" bind:value={formResetTtlMin} />
					</div>
					<div>
						<label class="label text-xs" for="realm-ttl-invite">Invite (hr)</label>
						<input id="realm-ttl-invite" type="number" min="1" class="input rounded-[3px]! font-mono text-xs" bind:value={formInviteTtlHours} />
					</div>
					<div>
						<label class="label text-xs" for="realm-ttl-magic">Magic (min)</label>
						<input id="realm-ttl-magic" type="number" min="5" class="input rounded-[3px]! font-mono text-xs" bind:value={formMagicTtlMin} />
					</div>
					<div>
						<label class="label text-xs" for="realm-ttl-verify">Verify (hr)</label>
						<input id="realm-ttl-verify" type="number" min="1" class="input rounded-[3px]! font-mono text-xs" bind:value={formVerifyTtlHours} />
					</div>
				</div>

				{#if editingRealm}
					{@const sites = boundSitesFor(editingRealm)}
					<div class="border-t pt-3" style="border-color: var(--border);">
						<div class="mb-2 flex items-center gap-1.5 text-xs font-semibold" style="color: var(--text-muted);">
							<Globe class="h-3.5 w-3.5" />
							<span>Bound Sites ({sites.length})</span>
						</div>
						{#if sites.length === 0}
							<p class="text-xs" style="color: var(--text-muted);">
								No sites attached yet. Connect a site under <strong>Sites &amp; Domains → Halo</strong>.
							</p>
						{:else}
							<div class="flex flex-wrap gap-1.5">
								{#each sites as site (site)}
									<a
										href="/domains/{enc(site)}?tab=halo"
										class="btn btn-sm btn-secondary rounded-[3px]! px-2! py-1! font-mono text-xs"
									>
										<span>{site}</span>
										<ExternalLink class="h-3 w-3" />
									</a>
								{/each}
							</div>
						{/if}
					</div>
				{/if}
			</div>
		</CollapsibleSection>
	</form>

	{#snippet footer()}
		<button type="button" class="btn btn-secondary rounded-[3px]!" onclick={() => (slideOpen = false)}>
			Cancel
		</button>
		<button type="submit" form="halo-realm-form" class="btn btn-primary rounded-[3px]!" disabled={saving}>
			<KeyRound class="h-4 w-4" />
			{saving ? 'Saving…' : editingRealm ? 'Save Realm' : 'Create Realm'}
		</button>
	{/snippet}
</SlideOver>
