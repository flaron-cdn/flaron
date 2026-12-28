// Local DTO definitions for the Halo AAA Identity & Access console (/halo) and HaloTab.
// Kept self-contained under routes/halo/ to avoid collisions with shared types.ts edits.

import type { EdgeSovereigntyPolicy } from '$lib/types';

export type HaloFieldRequirement = 'hidden' | 'optional' | 'required';
export type HaloCustomFieldType = 'text' | 'email' | 'tel' | 'url' | 'select' | 'boolean';
export type HaloRegistrationMode = 'closed' | 'invite_only' | 'open';
export type HaloEmailMode = 'required_verified' | 'required_unverified' | 'optional' | 'none';
export type HaloLoginMethod = 'password' | 'passkey' | 'magic_link' | 'totp';
export type HaloMFAPolicy = 'off' | 'optional' | 'required';
export type HaloJWTAlgorithm = 'ES256' | 'RS256' | 'EdDSA';
export type HaloColorMode = 'auto' | 'light' | 'dark';
export type HaloEmailProviderType = 'ses' | 'mailgun' | 'resend' | 'custom';
export type HaloDomainMode = 'gate' | 'passthrough';
export type HaloRealmRole = '' | 'admin' | 'owner';
export type HaloPasswordCharClass = 'upper' | 'lower' | 'digit' | 'special';
export type HaloPasswordComboMode = 'and' | 'or';

export interface HaloPasswordPolicyDTO {
	min_length?: number;
	min_strength?: number;
	min_char_classes?: number;
	min_chars_per_class?: number;
	required_classes?: HaloPasswordCharClass[];
	combination_mode?: HaloPasswordComboMode;
	check_hibp?: boolean;
	hibp_min_count?: number;
	reject_user_context?: boolean;
}

export interface HaloRoleDefDTO {
	name: string;
	label?: string;
	description?: string;
}

export interface HaloGroupDefDTO {
	name: string;
	label?: string;
	description?: string;
	roles?: string[];
	included_groups?: string[];
}

export interface HaloProfileFieldPolicyDTO {
	field_name: string;
	requirement: HaloFieldRequirement;
	user_editable: boolean;
	include_in_jwt: boolean;
}

export interface HaloCustomFieldDefDTO {
	key: string;
	label: string;
	field_type: HaloCustomFieldType;
	options?: string[];
	requirement: HaloFieldRequirement;
	user_editable: boolean;
	include_in_jwt: boolean;
}

export interface HaloAuthPolicyDTO {
	registration_mode: HaloRegistrationMode;
	email_mode: HaloEmailMode;
	allowed_login_methods: HaloLoginMethod[];
	mfa_policy: HaloMFAPolicy;
	check_breached_passwords: boolean;
	disable_device_approval?: boolean;
	password_policy?: HaloPasswordPolicyDTO;
	require_form_gate: boolean;
	pow_difficulty: number;
	reset_token_ttl_minutes: number;
	invite_token_ttl_hours: number;
	magic_token_ttl_minutes: number;
	verify_token_ttl_hours: number;
	field_policies: HaloProfileFieldPolicyDTO[];
	custom_fields: HaloCustomFieldDefDTO[];
}

export interface HaloThemeAssetDTO {
	content_type: string;
	data_base64?: string;
	size_bytes?: number;
}

export interface HaloThemeConfigDTO {
	brand_name?: string;
	logo_url?: string;
	accent_color?: string;
	color_mode?: HaloColorMode;
	custom_css?: string;
	page_templates?: Record<string, string>;
	email_templates?: Record<string, string>;
	email_subjects?: Record<string, string>;
	assets?: Record<string, HaloThemeAssetDTO>;
	support_url?: string;
	privacy_url?: string;
	terms_url?: string;
}

export interface HaloSigningKeyDTO {
	kid: string;
	algorithm: HaloJWTAlgorithm | string;
	public_jwk_json?: string;
	created_at_unix?: number;
	retire_at_unix?: number;
	primary: boolean;
}

export interface HaloEffectiveSovereigntyDTO {
	source: string;
	source_label?: string;
	group_id?: string;
	group_name?: string;
	restricted: boolean;
	compliant_count: number;
	excluded_count: number;
	compliant_nodes?: string[];
	excluded_nodes?: string[];
}

export interface HaloRealmDTO {
	id: string;
	display_name: string;
	rp_id?: string;
	rp_name?: string;
	cookie_domain?: string;
	cookie_name?: string;
	session_ttl_days?: number;
	jwt_algorithm?: HaloJWTAlgorithm | string;
	jwt_ttl_seconds?: number;
	jwt_header_name?: string;
	jwt_issuer?: string;
	jwt_audience?: string;
	signing_keys?: HaloSigningKeyDTO[];
	email_provider_id?: string;
	default_return_url?: string;
	auth_policy?: HaloAuthPolicyDTO;
	theme?: HaloThemeConfigDTO;
	bound_domains?: string[];
	sovereignty_group_id?: string;
	sovereignty?: EdgeSovereigntyPolicy;
	encrypt_users_at_rest?: boolean;
	dek_version?: number;
	effective_sovereignty?: HaloEffectiveSovereigntyDTO;
	realm_admin_roles?: string[];
	realm_owner_roles?: string[];
	role_definitions?: HaloRoleDefDTO[];
	group_definitions?: HaloGroupDefDTO[];
	created_at_unix?: number;
	updated_at_unix?: number;
}

export interface HaloRealmRequest {
	id?: string;
	display_name: string;
	rp_id?: string;
	rp_name?: string;
	cookie_domain?: string;
	cookie_name?: string;
	session_ttl_days?: number;
	jwt_algorithm?: HaloJWTAlgorithm;
	jwt_ttl_seconds?: number;
	jwt_header_name?: string;
	jwt_issuer?: string;
	jwt_audience?: string;
	email_provider_id?: string;
	default_return_url?: string;
	auth_policy: HaloAuthPolicyDTO;
	theme?: HaloThemeConfigDTO;
	sovereignty_group_id?: string;
	sovereignty?: EdgeSovereigntyPolicy;
	encrypt_users_at_rest?: boolean;
	realm_admin_roles?: string[];
	realm_owner_roles?: string[];
	role_definitions?: HaloRoleDefDTO[];
	group_definitions?: HaloGroupDefDTO[];
}

export interface HaloPasskeySummaryDTO {
	id: string;
	name?: string;
	created_at_unix?: number;
	last_used_at_unix?: number;
}

export interface HaloUserRecordDTO {
	id: string;
	realm_id: string;
	username: string;
	email?: string;
	email_verified?: boolean;
	pending_email?: string;
	display_name?: string;
	given_name?: string;
	family_name?: string;
	phone_number?: string;
	locale?: string;
	timezone?: string;
	custom_fields?: Record<string, string>;
	has_password?: boolean;
	password_disabled?: boolean;
	enabled_login_methods?: string[];
	disabled?: boolean;
	roles?: string[];
	groups?: string[];
	realm_role?: HaloRealmRole;
	effective_roles?: string[];
	effective_groups?: string[];
	session_epoch?: number;
	totp_enabled?: boolean;
	passkey_count?: number;
	passkeys?: HaloPasskeySummaryDTO[];
	created_at_unix?: number;
	updated_at_unix?: number;
	last_login_at_unix?: number;
}

export interface HaloInviteDTO {
	token_hash: string;
	username?: string;
	lock_username?: boolean;
	display_name?: string;
	email?: string;
	roles?: string[];
	groups?: string[];
	realm_role?: HaloRealmRole;
	created_by?: string;
	created_at_unix?: number;
	expires_at_unix?: number;
}

export interface HaloInviteCreateRequest {
	username?: string;
	lock_username?: boolean;
	display_name?: string;
	email?: string;
	roles?: string[];
	groups?: string[];
	realm_role?: HaloRealmRole;
	ttl_hours?: number;
	base_url?: string;
	send_email?: boolean;
}

export interface HaloInviteCreateResponse extends HaloInviteDTO {
	invite_url?: string;
	email_sent?: boolean;
	email_error?: string;
}

export interface HaloResetLinkRequest {
	ttl_minutes?: number;
	clear_mfa?: boolean;
	base_url?: string;
}

export interface HaloResetLinkResponse {
	token_hash: string;
	reset_url: string;
	expires_at_unix: number;
	mfa_cleared?: boolean;
}

export interface HaloTokenRecordDTO {
	realm_id: string;
	token_hash: string;
	purpose: string;
	user_id?: string;
	email?: string;
	roles?: string[];
	groups?: string[];
	expires_at_unix?: number;
	created_at_unix?: number;
}

export interface HaloEmailProviderDTO {
	id: string;
	name: string;
	provider_type: HaloEmailProviderType | string;
	from_address: string;
	from_name?: string;
	reply_to?: string;
	has_api_key?: boolean;
	aws_access_key_id?: string;
	has_aws_secret?: boolean;
	aws_region?: string;
	mailgun_domain?: string;
	mailgun_base_url?: string;
	custom_url?: string;
	custom_headers?: Record<string, string>;
	custom_body_template?: string;
	created_at_unix?: number;
	updated_at_unix?: number;
}

export interface HaloEmailProviderRequest {
	id?: string;
	name: string;
	provider_type: HaloEmailProviderType;
	from_address: string;
	from_name?: string;
	reply_to?: string;
	api_key?: string;
	aws_access_key_id?: string;
	aws_secret_access_key?: string;
	aws_region?: string;
	mailgun_domain?: string;
	mailgun_base_url?: string;
	custom_url?: string;
	custom_headers?: Record<string, string>;
	custom_body_template?: string;
}

export interface HaloEmailTestResponse {
	status?: string;
	provider_message_id?: string;
	provider_type?: string;
	status_code?: number;
	error?: string;
}

export interface HaloAuditEntryDTO {
	id?: string;
	timestamp: string;
	event?: string;
	action?: string;
	realm_id?: string;
	user?: string;
	actor?: string;
	resource?: string;
	result?: string;
	outcome?: string;
	source_ip?: string;
	detail?: string;
}

export interface HaloTemplatePreviewResponse {
	html?: string;
	text?: string;
	subject?: string;
}

export interface HaloPathRuleDTO {
	path_prefix: string;
	methods?: string[];
	required_roles?: string[];
	require_mfa?: boolean;
}

export interface HaloDomainConfigDTO {
	enabled: boolean;
	users?: string[];
	exclude_path_prefixes?: string[];
	cookie_name?: string;
	session_ttl_days?: number;
	realm_id?: string;
	mode?: HaloDomainMode | string;
	expose_root_routes?: boolean;
	login_path?: string;
	logout_path?: string;
	register_path?: string;
	account_path?: string;
	protected_rules?: HaloPathRuleDTO[];
	allow_onion_http?: boolean;
}

export interface HaloOIDCClientDTO {
	client_id: string;
	realm_id: string;
	name: string;
	enabled: boolean;
	public: boolean;
	has_client_secret: boolean;
	redirect_uris: string[];
	post_logout_redirect_uris?: string[];
	allowed_scopes: string[];
	required_roles?: string[];
	required_groups?: string[];
	require_pkce: boolean;
	skip_consent: boolean;
	id_token_alg?: string;
	access_token_ttl_seconds: number;
	refresh_token_ttl_days: number;
	revoked_before_unix?: number;
	created_at_unix?: number;
	updated_at_unix?: number;
}

export interface HaloOIDCClientRequest {
	client_id?: string;
	name: string;
	enabled: boolean;
	public: boolean;
	redirect_uris: string[];
	post_logout_redirect_uris?: string[];
	allowed_scopes: string[];
	required_roles?: string[];
	required_groups?: string[];
	require_pkce: boolean;
	skip_consent: boolean;
	id_token_alg?: string;
	access_token_ttl_seconds: number;
	refresh_token_ttl_days: number;
}

export interface HaloOIDCClientSecretResponse extends HaloOIDCClientDTO {
	client_secret?: string;
}

export type HaloWebhookEvent =
	| 'user.created'
	| 'user.updated'
	| 'user.disabled'
	| 'user.deleted'
	| 'user.roles_changed'
	| 'user.session_revoked';

export interface HaloWebhookDeliveryDTO {
	delivery_id: string;
	event: string;
	status_code: number;
	ok: boolean;
	error?: string;
	attempts: number;
	timestamp_unix: number;
	duration_ms: number;
}

export interface HaloWebhookDTO {
	id: string;
	realm_id: string;
	name: string;
	url: string;
	events: string[];
	enabled: boolean;
	has_secret: boolean;
	created_at_unix?: number;
	updated_at_unix?: number;
	recent_deliveries?: HaloWebhookDeliveryDTO[];
}

export interface HaloWebhookRequest {
	name: string;
	url: string;
	events: string[];
	enabled: boolean;
}

export interface HaloWebhookSecretResponse extends HaloWebhookDTO {
	secret?: string;
}

export const BUILTIN_PROFILE_FIELDS: Array<{ name: string; label: string }> = [
	{ name: 'display_name', label: 'Display Name' },
	{ name: 'given_name', label: 'First / Given Name' },
	{ name: 'family_name', label: 'Last / Family Name' },
	{ name: 'phone_number', label: 'Phone Number' },
	{ name: 'address', label: 'Mailing Address' },
	{ name: 'locale', label: 'Language / Locale' },
	{ name: 'timezone', label: 'Timezone' }
];

export function defaultAuthPolicy(): HaloAuthPolicyDTO {
	return {
		registration_mode: 'invite_only',
		email_mode: 'required_verified',
		allowed_login_methods: ['password', 'passkey', 'totp'],
		mfa_policy: 'optional',
		check_breached_passwords: true,
		require_form_gate: true,
		pow_difficulty: 0,
		reset_token_ttl_minutes: 30,
		invite_token_ttl_hours: 72,
		magic_token_ttl_minutes: 15,
		verify_token_ttl_hours: 24,
		field_policies: BUILTIN_PROFILE_FIELDS.map((f) => ({
			field_name: f.name,
			requirement: f.name === 'display_name' ? 'optional' : 'hidden',
			user_editable: true,
			include_in_jwt: f.name === 'display_name'
		})),
		custom_fields: []
	};
}

export function unwrapList<T>(res: unknown, key: string): T[] {
	if (Array.isArray(res)) return res as T[];
	if (res && typeof res === 'object' && key in res) {
		const val = (res as Record<string, unknown>)[key];
		if (Array.isArray(val)) return val as T[];
	}
	return [];
}
