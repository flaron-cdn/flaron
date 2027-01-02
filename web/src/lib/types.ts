// Complete TypeScript contracts matching Flaron Admin REST API & SSE (#120, #322, #379, #453, #480, #530, #588, #757)

export type TriState = '' | 'enabled' | 'disabled';
export type OriginTLSVerifyMode = '' | 'strict' | 'permissive_warn' | 'insecure';
export type OriginCATrustPolicy =
	| ''
	| 'system_and_cluster'
	| 'pinned_only'
	| 'system_only'
	| 'flaron_ca_only';
export type OriginMTLSMode = '' | 'off' | 'cluster' | 'per_origin';
export type OriginHTTPProtocol = '' | 'auto' | 'http1' | 'http2';
export type LogLevel = '' | 'debug' | 'info' | 'warn' | 'error';
export type EdgeSovereigntyMode = '' | 'allow' | 'deny' | 'unrestricted';
export type TorExitPolicy = '' | 'allow' | 'challenge' | 'rate_limit' | 'block';

export interface EdgeSovereigntyPolicy {
	mode: EdgeSovereigntyMode;
	countries?: string[];
	continents?: string[];
	node_ids?: string[];
	strict_cert_residency?: boolean;
	strict_cache_residency?: boolean;
	blocked_http_status?: number;
	fail_closed_unknown_geo?: boolean;
}

export interface SovereigntyNodeSummary {
	id: string;
	location?: string;
	country?: string;
	continent?: string;
	healthy: boolean;
	reason?: string;
}

export interface EffectiveSovereigntySummary {
	source:
		| 'domain'
		| 'domain_group'
		| 'legacy_allowed_edges'
		| 'zone'
		| 'zone_group'
		| 'global'
		| 'unrestricted'
		| string;
	source_label: string;
	group_id?: string;
	group_name?: string;
	policy: EdgeSovereigntyPolicy;
	compliant_count: number;
	excluded_count: number;
	total_nodes: number;
	wildcard_overlap_warning?: string;
}

export interface SovereigntyPolicyGroup {
	id: string;
	name: string;
	description?: string;
	policy: EdgeSovereigntyPolicy;
	compliant_count: number;
	excluded_count: number;
	total_nodes: number;
	domains?: string[];
	zones?: string[];
	created_at?: string;
	updated_at?: string;
}

export interface SovereigntyPreviewRequest {
	policy?: EdgeSovereigntyPolicy | null;
	group_id?: string;
	domain?: string;
	zone?: string;
}

export interface SovereigntyPreviewResponse {
	source: string;
	source_label: string;
	policy: EdgeSovereigntyPolicy;
	compliant_nodes: SovereigntyNodeSummary[];
	excluded_nodes: SovereigntyNodeSummary[];
	compliant_count: number;
	excluded_count: number;
	healthy_compliant_count: number;
	total_nodes: number;
	affected_domains?: string[];
	warnings?: string[];
	wildcard_overlap_warning?: string;
}

export interface CertKeyResidency {
	strict: boolean;
	compliant_count: number;
	excluded_count: number;
	total_nodes: number;
	source: string;
	wildcard_overlap_warning?: string;
}

export interface SecurityHeadersConfig {
	enabled?: TriState;
	hsts_max_age_seconds?: number;
	hsts_include_subdomains?: TriState;
	hsts_preload?: TriState;
	x_frame_options?: string;
	referrer_policy?: string;
	nosniff?: TriState;
}

export interface OriginTLSSummary {
	default_mode: 'strict' | 'permissive_warn' | 'insecure' | string;
	permissive_origins: string[];
	insecure_origins: string[];
	env_insecure_fallback: boolean;
}

export interface TrustedOriginCA {
	id: string;
	name: string;
	pem: string;
	subject: string;
	issuer: string;
	sha256_fingerprint: string;
	not_before?: string;
	not_after?: string;
	added_at?: string;
	added_by?: string;
	scoped_origin?: string;
	pinned_origins?: string[];
}

export interface RejectedOriginCA {
	sha256_fingerprint: string;
	subject: string;
	issuer: string;
	is_ca: boolean;
	not_before?: string;
	not_after?: string;
	pem: string;
	origin_host: string;
	sni: string;
	error_reason: string;
	mode: 'rejected' | 'permissive_warning' | string;
	first_seen?: string;
	last_seen?: string;
	hit_count: number;
	node_ids: string[];
}

export interface AuthMe {
	username: string;
	role: 'admin' | 'operator' | string;
	is_admin: boolean;
	can_manage?: boolean;
	allowed_domains: string[];
	scopes?: string[];
	key_id?: string;
	last_login?: string;
	mfa_enabled?: boolean;
	totp_enabled?: boolean;
	passkey_count?: number;
	recovery_codes_remaining?: number;
	mfa_required?: boolean;
	mfa_enroll_required?: boolean;
	amr?: string[];
}

export interface LoginChallengeResponse {
	username: string;
	mfa_required?: boolean;
	mfa_enrollment_required?: boolean;
	methods?: string[];
}

export type LoginResult = AuthMe | LoginChallengeResponse;

export interface PasskeyMetadata {
	id: string;
	name: string;
	sign_count?: number;
	backup_eligible?: boolean;
	backup_state?: boolean;
	transports?: string[];
	created_at?: string;
	last_used_at?: string;
}

export interface AccountSecurity {
	username: string;
	mfa_enabled: boolean;
	totp_enabled: boolean;
	passkey_count: number;
	recovery_codes_remaining: number;
	mfa_required: boolean;
	amr?: string[];
	passkeys: PasskeyMetadata[];
}

export interface TOTPSetupResponse {
	secret: string;
	secret_formatted: string;
	otpauth_uri: string;
	qr_svg: string;
}

export interface TOTPConfirmResponse {
	totp_enabled: boolean;
	mfa_enabled: boolean;
	recovery_codes: string[];
	recovery_codes_remaining: number;
}

export interface PasskeyRegisterFinishResponse {
	passkey: PasskeyMetadata;
	mfa_enabled: boolean;
	recovery_codes?: string[];
	recovery_codes_remaining: number;
}

export interface RecoveryCodesResponse {
	recovery_codes: string[];
	recovery_codes_remaining: number;
}

export interface ClusterNodeSSE {
	id: string;
	location?: string;
	public_ip?: string;
	public_ipv6?: string;
	raft_address?: string;
	continent?: string;
	country?: string;
	raft_role: 'leader' | 'voter' | 'follower' | string;
	joined_at?: string;
	draining: boolean;
	healthy: boolean;
}

export interface ClusterSSEPayload {
	node_id: string;
	health_status: 'healthy' | 'degraded' | 'warning' | string;
	raft_state: string;
	leader_id: string;
	raft_term: number;
	raft_index: number;
	voter_count: number;
	uptime_seconds: number;
	domain_count: number;
	zone_count: number;
	cert_count: number;
	expiring_cert_count: number;
	nodes: ClusterNodeSSE[];
}

export interface ClusterStatusResponse {
	local_id: string;
	state: string;
	leader: string;
	leader_addr: string;
	term: number;
	voters: number;
	peers?: string[];
}

// --- Domains ---
export interface ExtraPort {
	port: number;
	origin_port?: number;
	protocol?: string;
}

export interface HealthCheckConfig {
	path?: string;
	interval_seconds?: number;
	timeout_seconds?: number;
	failure_threshold?: number;
}

export interface BucketBindingCapabilities {
	can_read?: boolean;
	can_write?: boolean;
	can_list?: boolean;
	can_delete?: boolean;
}

export interface BucketBinding {
	logical_name: string;
	bucket_id: string;
	capabilities?: BucketBindingCapabilities;
	quota_bytes?: number;
	max_object_size_bytes?: number;
}

export type ACMEChallengeMode = '' | 'auto' | 'dns01' | 'http01';

export interface DomainConfig {
	domain: string;
	origin: string;
	websocket?: boolean;
	waf_enabled?: boolean;
	waf_paranoia_level?: number;
	waf_detection_only?: boolean;
	waf_max_body_bytes?: number;
	waf_custom_rules?: string[];
	waf_body_bypass_prefixes?: string[];
	waf_body_limit_action?: '' | 'reject' | 'skip';
	cache_enabled?: boolean;
	probe_inject?: boolean;
	probe_inject_exclude_prefixes?: string[];
	max_body_bytes?: number;
	proxy_timeout_seconds?: number;
	acme_staging?: TriState;
	acme_challenge_mode?: ACMEChallengeMode;
	acme_http01_passthrough?: boolean;
	acme_http01_port?: number;
	security_headers?: SecurityHeadersConfig | null;
	ipv6_preferred?: boolean;
	redirect_to?: string;
	redirect_status?: number;
	wildcard?: boolean;
	extra_ports?: ExtraPort[];
	health_check?: HealthCheckConfig;
	allowed_edges?: string[];
	sovereignty?: EdgeSovereigntyPolicy | null;
	sovereignty_group_id?: string;
	effective_sovereignty?: EffectiveSovereigntySummary | null;
	bucket_bindings?: BucketBinding[];
	shield_enabled?: boolean;
	shield_mode?: string;
	cors_enabled?: boolean;
	cors_learning?: boolean;
	halo_enabled?: boolean;
	nebula_enabled?: boolean;
	password_config?: DomainPasswordConfig;
	comet_profile?: string;
	comet_path_prefixes?: string[];
	has_cert?: boolean;
	created_at?: string;
	updated_at?: string;
}

export interface DomainBulkUpdateRequest {
	domains: string[];
	waf_enabled?: boolean;
	cache_enabled?: boolean;
	probe_inject?: boolean;
	shield_enabled?: boolean;
	shield_mode?: string;
}

// --- Shield ---
export interface ShieldAssetMeta {
	content_type: string;
	size: number;
}

export interface ShieldThemeConfig {
	title?: string;
	subtitle?: string;
	challenge_message?: string;
	rate_limit_title?: string;
	rate_limit_message?: string;
	contact_url?: string;
	login_url?: string;
	login_label?: string;
	logo_url?: string;
	done_logo_url?: string;
	custom_css?: string;
	custom_challenge_html?: string;
	custom_429_html?: string;
	assets?: Record<string, ShieldAssetMeta>;
}

export interface AuthVerifierRule {
	name?: string;
	local_storage_key?: string;
	local_storage_json_path?: string;
	cookie_names?: string[];
	header_bearer?: boolean;
	header_name?: string;
	query_param?: string;
	verify_method?: string;
	verify_path?: string;
	verify_host?: string;
	credential_placement?: string;
	json_body_field?: string;
	verify_header_name?: string;
	verify_cookie_name?: string;
	valid_status_codes?: number[];
	valid_json_field?: string;
	require_jwt_format?: boolean;
	min_token_length?: number;
}

export interface ShieldAuthConfig {
	enabled: boolean;
	cookie_name?: string;
	session_ttl_seconds?: number;
	cache_ttl_seconds?: number;
	negative_cache_ttl_seconds?: number;
	inject_spa_bridge?: boolean;
	rules?: AuthVerifierRule[];
}

export interface RateLimitTier {
	name?: string;
	path_regex?: string;
	query_regex?: string;
	global_rps?: number;
	global_burst?: number;
	per_ip_rps?: number;
	per_ip_burst?: number;
	scope?: 'node' | 'cluster' | string;
	key_by?: 'ip' | 'subnet' | 'asn' | 'ja4' | 'global' | string;
	ua_classes?: string[];
	pow_verified?: '' | 'verified' | 'unverified' | string;
	user_agent_regex?: string;
	asns?: string[];
	exempt_reasons?: string[];
	isolated?: boolean;
	bypass?: boolean;
}

export interface ShieldRateLimitConfig {
	enabled: boolean;
	global_rps?: number;
	global_burst?: number;
	per_ip_rps?: number;
	per_ip_burst?: number;
	unverified_global_rps?: number;
	unverified_global_burst?: number;
	unverified_per_ip_rps?: number;
	unverified_per_ip_burst?: number;
	tiers?: RateLimitTier[];
	retry_after_seconds?: number;
	scope?: 'node' | 'cluster' | string;
	key_by?: 'ip' | 'subnet' | 'asn' | 'ja4' | 'global' | string;
	strict_factor?: number;
}

export interface ShieldProfile {
	id: string;
	name: string;
	description?: string;
	allow_cidrs?: string[];
	allow_user_agents?: string[];
	allow_path_prefixes?: string[];
	allow_path_regexes?: string[];
	exempt_accept_headers?: string[];
	extra_drop_user_agents?: string[];
	rate_limit_tiers?: RateLimitTier[];
	domains?: string[];
	created_at?: string;
	updated_at?: string;
}

export interface ShieldPoWConfig {
	enabled: boolean;
	difficulty?: number;
	max_difficulty?: number;
	clearance_ttl_hours?: number;
	challenge_http_code?: number;
	challenge_before_cache?: boolean;
	bind_ip_prefix?: boolean;
	cookie_binding?: 'none' | 'ip' | 'subnet' | 'asn' | string;
	headless_threshold?: number;
	headless_action?: 'log' | 'bump_pow' | 'strict_ratelimit' | 'drop' | string;
	headless_pow_bonus?: number;
}

export type ShieldChallengeMode = 'interstitial' | 'passive' | 'off' | string;
export type ShieldFormGateMode = 'invisible' | 'managed' | 'interactive' | string;

export interface ShieldPrivacyPassConfig {
	enabled: boolean;
	self_issuer_enabled?: boolean;
	batch_size?: number;
	external_issuer_urls?: string[];
}

export interface ShieldBehaviouralConfig {
	enabled: boolean;
	honeypot_enabled?: boolean;
	timing_enabled?: boolean;
	min_form_dwell_ms?: number;
	entropy_threshold?: number;
	tor_safe_mode?: boolean;
}

export interface ShieldFormGateConfig {
	enabled: boolean;
	default_mode?: ShieldFormGateMode;
	site_key?: string;
	secret_key?: string;
	has_secret_key?: boolean;
	protected_post_paths?: string[];
	token_ttl_seconds?: number;
}

export interface ShieldPPKeySummary {
	key_id: string;
	token_key_id?: string;
	created_at_unix?: number;
	retire_at_unix?: number;
	primary?: boolean;
}

export interface ShieldPrivacyPassIssuerSummary {
	key_id: string;
	token_key_id?: string;
	created_at_unix?: number;
	retire_at_unix?: number;
	primary?: boolean;
	retiring_keys?: ShieldPPKeySummary[];
}

export interface ShieldConfig {
	enabled: boolean;
	mode: 'enforce' | 'monitor' | string;
	challenge_mode?: ShieldChallengeMode;
	theme?: ShieldThemeConfig;
	drop_ai_scrapers?: boolean;
	extra_drop_user_agents?: string[];
	allow_cidrs?: string[];
	allow_path_prefixes?: string[];
	allow_path_regexes?: string[];
	allow_user_agents?: string[];
	exempt_api_from_pow?: boolean;
	exempt_static_assets?: boolean;
	exempt_well_known?: boolean;
	exempt_machine_metadata?: boolean;
	exempt_non_get_from_pow?: boolean;
	exempt_accept_headers?: string[];
	exempt_accept_from_rate_limit?: boolean;
	profile_ids?: string[];
	auth?: ShieldAuthConfig;
	rate_limit?: ShieldRateLimitConfig;
	pow?: ShieldPoWConfig;
	privacy_pass?: ShieldPrivacyPassConfig;
	behavioural?: ShieldBehaviouralConfig;
	form_gate?: ShieldFormGateConfig;
	under_attack?: boolean;
	under_attack_pow_bonus?: number;
	under_attack_rps_factor?: number;
	tor_exit_policy?: TorExitPolicy;
	tor_rfp_tolerance?: boolean;
	tor_pow_difficulty?: number;
	tor_rate_limit_rpm?: number;
}

// --- Tor & v3 Onion Services ---
export interface TorOnionBalanceBackendStatus {
	node_id: string;
	backend_address?: string;
	healthy: boolean;
	intro_points: number;
	last_fetched_at?: string;
	error?: string;
}

export interface TorOnionBalanceStatus {
	mode: string;
	coordinator_node_id?: string;
	backend_count: number;
	healthy_backends: number;
	intro_point_count: number;
	last_published_at?: string;
	backends?: TorOnionBalanceBackendStatus[];
}

export interface OnionServiceConfig {
	id: string;
	name: string;
	enabled: boolean;
	onion_address: string;
	base_domain: string;
	domain_aliases?: Record<string, string>;
	advertise_onion_location?: boolean;
	rewrite_response_bodies?: boolean;
	include_subdomains?: boolean;
	onionbalance_enabled?: boolean;
	onionbalance_nodes?: string[];
	effective_backend_nodes?: string[];
	key_version?: number;
	has_key?: boolean;
	active_node_id?: string;
	sovereignty?: EdgeSovereigntyPolicy | null;
	sovereignty_group_id?: string;
	effective_sovereignty?: EffectiveSovereigntySummary | null;
	created_at?: string;
	updated_at?: string;
}

export interface OnionServiceRequest {
	id?: string;
	name: string;
	enabled: boolean;
	base_domain: string;
	domain_aliases?: Record<string, string>;
	advertise_onion_location?: boolean;
	rewrite_response_bodies?: boolean;
	include_subdomains?: boolean;
	onionbalance_enabled?: boolean;
	onionbalance_nodes?: string[];
	key_mode?: 'generate' | 'import' | '';
	private_key_b64?: string;
	sovereignty?: EdgeSovereigntyPolicy | null;
	sovereignty_group_id?: string;
	force_empty_fleet?: boolean;
}

export interface TorActiveServiceStatus {
	id: string;
	onion_address: string;
	active: boolean;
	error?: string;
	onionbalance?: TorOnionBalanceStatus;
}

export interface TorNodeStatus {
	node_id: string;
	tor_onion_eligible?: TriState;
	connected: boolean;
	tor_version?: string;
	single_onion_mode: boolean;
	ob_backend_address?: string;
	active_services?: TorActiveServiceStatus[];
	exit_list_count?: number;
	exit_list_updated_at?: string;
	error?: string;
}

export interface TorPeerError {
	node_id: string;
	error: string;
}

export interface TorFleetStatus {
	exit_list_enabled: boolean;
	exit_list_count: number;
	exit_list_updated_at?: string;
	connected_nodes: number;
	total_nodes: number;
	active_onion_count: number;
	nodes: TorNodeStatus[];
	peer_errors?: TorPeerError[];
}

// --- Cache Policy ---
export interface CachePathRule {
	path_prefix: string;
	ttl_seconds?: number;
	bypass?: boolean;
}

export interface CachePolicy {
	cache_unauth_html: boolean;
	cache_unauth_json: boolean;
	default_unauth_ttl_seconds?: number;
	stale_while_revalidate_seconds?: number;
	path_rules?: CachePathRule[];
	bypass_path_prefixes?: string[];
}

export interface CachePurgeResponse {
	status: string;
	domain: string;
	edges?: Record<string, string>;
}

// --- Halo & Secrets ---
export interface HaloPathRule {
	path_prefix: string;
	methods?: string[];
	required_roles?: string[];
	require_mfa?: boolean;
}

export interface HaloConfig {
	enabled: boolean;
	users: string[];
	exclude_path_prefixes?: string[];
	cookie_name?: string;
	session_ttl_days?: number;
	realm_id?: string;
	mode?: 'gate' | 'passthrough' | string;
	expose_root_routes?: boolean;
	login_path?: string;
	logout_path?: string;
	register_path?: string;
	account_path?: string;
	protected_rules?: HaloPathRule[];
	allow_onion_http?: boolean;
}

export interface HaloProfileFieldPolicy {
	field_name: string;
	requirement: 'hidden' | 'optional' | 'required' | string;
	user_editable?: boolean;
	include_in_jwt?: boolean;
}

export interface HaloCustomFieldDef {
	key: string;
	label: string;
	field_type: 'text' | 'email' | 'tel' | 'url' | 'select' | 'boolean' | string;
	options?: string[];
	requirement: 'hidden' | 'optional' | 'required' | string;
	user_editable?: boolean;
	include_in_jwt?: boolean;
}

export type HaloPasswordCharClass = 'upper' | 'lower' | 'digit' | 'special';
export type HaloPasswordComboMode = 'and' | 'or';

export interface HaloPasswordPolicy {
	min_length?: number;
	min_strength?: number;
	min_char_classes?: number;
	min_chars_per_class?: number;
	required_classes?: HaloPasswordCharClass[];
	combination_mode?: HaloPasswordComboMode | string;
	check_hibp?: boolean;
	hibp_min_count?: number;
	reject_user_context?: boolean;
}

export interface DomainPasswordConfig {
	enabled: boolean;
	policy?: HaloPasswordPolicy;
	check_breached_offline?: boolean;
	verify_secret?: string;
	has_verify_secret?: boolean;
}

export interface HaloAuthPolicy {
	registration_mode: 'closed' | 'invite_only' | 'open' | string;
	email_mode: 'required_verified' | 'required_unverified' | 'optional' | 'none' | string;
	allowed_login_methods?: string[];
	mfa_policy: 'off' | 'optional' | 'required' | string;
	check_breached_passwords?: boolean;
	disable_device_approval?: boolean;
	password_policy?: HaloPasswordPolicy;
	require_form_gate?: boolean;
	pow_difficulty?: number;
	reset_token_ttl_minutes?: number;
	invite_token_ttl_hours?: number;
	magic_token_ttl_minutes?: number;
	verify_token_ttl_hours?: number;
	field_policies?: HaloProfileFieldPolicy[];
	custom_fields?: HaloCustomFieldDef[];
}

export interface HaloThemeConfig {
	brand_name?: string;
	logo_url?: string;
	accent_color?: string;
	color_mode?: 'dark' | 'light' | 'auto' | string;
	custom_css?: string;
	page_templates?: Record<string, string>;
	email_templates?: Record<string, string>;
	email_subjects?: Record<string, string>;
	assets?: Record<string, ShieldAssetMeta>;
	support_url?: string;
	privacy_url?: string;
	terms_url?: string;
}

export interface HaloSigningKey {
	kid: string;
	algorithm: 'ES256' | 'EdDSA' | string;
	public_jwk_json?: string;
	created_at_unix?: number;
	retire_at_unix?: number;
	primary?: boolean;
}

export interface HaloRealm {
	id: string;
	display_name: string;
	rp_id?: string;
	rp_name?: string;
	cookie_domain?: string;
	cookie_name?: string;
	session_ttl_days?: number;
	jwt_algorithm?: 'ES256' | 'EdDSA' | string;
	jwt_ttl_seconds?: number;
	jwt_header_name?: string;
	jwt_issuer?: string;
	jwt_audience?: string;
	signing_keys?: HaloSigningKey[];
	email_provider_id?: string;
	auth_policy?: HaloAuthPolicy;
	theme?: HaloThemeConfig;
	bound_domains?: string[];
	default_return_url?: string;
	created_at_unix?: number;
	updated_at_unix?: number;
}

export interface HaloAddress {
	formatted?: string;
	street_address?: string;
	locality?: string;
	region?: string;
	postal_code?: string;
	country?: string;
}

export interface HaloPasskeySummary {
	id: string;
	name: string;
	attestation_type?: string;
	sign_count?: number;
	backup_eligible?: boolean;
	backup_state?: boolean;
	transports?: string[];
	created_at_unix?: number;
	last_used_at_unix?: number;
}

export interface HaloUserRecord {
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
	address?: HaloAddress;
	locale?: string;
	timezone?: string;
	custom_fields?: Record<string, string>;
	password_disabled?: boolean;
	has_password?: boolean;
	enabled_login_methods?: string[];
	disabled?: boolean;
	roles?: string[];
	groups?: string[];
	session_epoch?: number;
	totp_enabled?: boolean;
	passkey_count?: number;
	passkeys?: HaloPasskeySummary[];
	created_at_unix?: number;
	updated_at_unix?: number;
	last_login_at_unix?: number;
}

export interface HaloTokenRecord {
	realm_id: string;
	token_hash?: string;
	purpose: 'reset' | 'verify' | 'invite' | 'magic_link' | 'email_change' | 'mfa_challenge' | string;
	user_id?: string;
	email?: string;
	roles?: string[];
	groups?: string[];
	expires_at_unix?: number;
	created_at_unix?: number;
}

export interface HaloEmailProvider {
	id: string;
	name: string;
	provider_type: 'ses' | 'mailgun' | 'resend' | 'custom' | string;
	from_address: string;
	from_name?: string;
	reply_to?: string;
	has_api_key?: boolean;
	has_aws_secret?: boolean;
	aws_access_key_id?: string;
	aws_region?: string;
	mailgun_domain?: string;
	mailgun_base_url?: string;
	custom_url?: string;
	custom_headers?: Record<string, string>;
	custom_body_template?: string;
	created_at_unix?: number;
	updated_at_unix?: number;
}

export interface SecretKey {
	key: string;
}

// --- Spark & Plasma KV (Read + Delete only) ---
export interface SparkKeyItem {
	key: string;
	value_size: number;
	ttl_remaining: number;
}

export interface SparkKeyDetail {
	key: string;
	value: string;
	value_size: number;
	ttl_remaining: number;
}

export interface PlasmaKeyItem {
	key: string;
}

export interface PlasmaKeyDetail {
	key: string;
	type: string;
	value?: string;
	counter_value?: number;
	base_node?: string;
	updated_at?: string;
	p_counters?: Record<string, number>;
	n_counters?: Record<string, number>;
}

// --- Origins ---
export interface OriginServer {
	name: string;
	address: string;
	port?: number;
	tls?: boolean;
	sni_hostname?: string;
	ipv4_addresses?: string[];
	ipv6_addresses?: string[];
	domains?: string[];
	tls_verify_mode?: OriginTLSVerifyMode;
	ca_trust_policy?: OriginCATrustPolicy;
	trusted_ca_ids?: string[];
	dial_timeout_seconds?: number;
	tls_handshake_timeout_seconds?: number;
	response_header_timeout_seconds?: number;
	idle_conn_timeout_seconds?: number;
	max_idle_conns_per_host?: number;
	http_protocol?: OriginHTTPProtocol;
	ipv6_preferred?: TriState;
	max_body_bytes?: number;
	acme_http01_passthrough?: boolean;
	acme_http01_port?: number;
	mtls_mode?: OriginMTLSMode;
	tunnel_enabled?: boolean;
	health_check?: HealthCheckConfig | null;
}

export interface ManagedCAStatus {
	initialized: boolean;
	id?: string;
	kind?: string;
	origin_name?: string;
	cert_pem?: string;
	retiring_cert_pem?: string;
	created_at?: string;
	rotated_at?: string;
	not_after?: string;
}

export interface IssuedOriginCert {
	cert_pem: string;
	key_pem: string;
	ca_pem: string;
	chain_pem: string;
	serial: string;
	sha256_fingerprint: string;
	sans: string[];
	not_before: string;
	not_after: string;
}

export interface OriginACMEEAB {
	kid: string;
	origin_name: string;
	label?: string;
	allowed_domains: string[];
	created_at?: string;
	created_by?: string;
	expires_at?: string;
	directory_url?: string;
	hmac_key?: string;
}

export interface OriginTunnelToken {
	id: string;
	origin_name: string;
	label?: string;
	created_at?: string;
	created_by?: string;
	token?: string;
	command?: string;
}

export interface OriginTunnelStatus {
	origin: string;
	connected: boolean;
	local_count: number;
	total_count: number;
	connected_nodes: string[];
}

// --- DNS, Nameservers & GeoRouting ---
export type DNSRecordType =
	| 'A'
	| 'AAAA'
	| 'CNAME'
	| 'MX'
	| 'TXT'
	| 'SRV'
	| 'NS'
	| 'DYNA'
	| 'ALIAS'
	| 'CAA'
	| 'HTTPS'
	| 'SVCB'
	| 'PTR'
	| 'TLSA'
	| 'SSHFP'
	| 'POOL';

export type TSIGAlgorithm = 'hmac-sha256' | 'hmac-sha512' | 'hmac-sha384' | 'hmac-sha1' | string;

export interface CAARecordData {
	flags: number;
	tag: 'issue' | 'issuewild' | 'iodef' | 'contactemail' | 'contactphone' | string;
	value: string;
}

export interface SVCBRecordData {
	priority: number;
	target: string;
	params?: Record<string, string>;
}

export interface TLSARecordData {
	usage: number;
	selector: number;
	matching_type: number;
	certificate: string;
}

export interface SSHFPRecordData {
	algorithm: number;
	fp_type: number;
	fingerprint: string;
}

export interface DNSForwardRule {
	subzone: string;
	upstream_servers: string[];
	max_cache_ttl_seconds?: number;
	forward_edns_ecs?: boolean;
	pass_dnssec?: boolean;
	enabled: boolean;
}

export interface ZoneSecondaryConfig {
	enabled: boolean;
	primary_servers: string[];
	tsig_name?: string;
	tsig_algorithm?: TSIGAlgorithm;
	tsig_secret?: string;
	clear_tsig_secret?: boolean;
	has_tsig_secret?: boolean;
	refresh_interval_seconds?: number;
	last_sync_at?: string;
	last_sync_serial?: number;
	last_sync_error?: string;
}

export interface ZoneTransferConfig {
	enabled: boolean;
	allowed_cidrs: string[];
	tsig_name?: string;
	tsig_algorithm?: TSIGAlgorithm;
	tsig_secret?: string;
	clear_tsig_secret?: boolean;
	has_tsig_secret?: boolean;
}

export interface DNSRRLConfig {
	enabled: TriState;
	responses_per_second?: number;
	errors_per_second?: number;
	window_seconds?: number;
	slip_ratio?: number;
	ipv4_prefix_len?: number;
	ipv6_prefix_len?: number;
	exempt_cidrs?: string[];
}

export interface DNSRRLNodeStats {
	node_id?: string;
	enabled?: boolean;
	dropped: number;
	slipped: number;
	allowed: number;
	error?: string;
}

export interface DNSRRLPeerError {
	node_id: string;
	error: string;
}

export interface DNSRRLStats {
	node: string;
	totals: {
		dropped: number;
		slipped: number;
		allowed: number;
	};
	nodes?: DNSRRLNodeStats[];
	peer_errors?: DNSRRLPeerError[];
}

export interface ZoneSyncResponse {
	status: string;
	zone: string;
	serial: number;
	record_count: number;
}

export interface DNSSECDSRecord {
	key_tag: number;
	algorithm: number;
	digest_type: number;
	digest: string;
	rr: string;
}

export interface ZoneDNSSECConfig {
	zone: string;
	enabled: boolean;
	algorithm: 'ECDSAP256SHA256' | 'ED25519' | string;
	nsec3_enabled: boolean;
	ksk_key_tag?: number;
	zsk_key_tag?: number;
	ksk_dnskey?: string;
	zsk_dnskey?: string;
	ds_records?: DNSSECDSRecord[];
	rotated_at?: string;
}

export interface DNSToken {
	id: string;
	name: string;
	zone: string;
	allowed_names: string[];
	allowed_types: string[];
	has_tsig: boolean;
	tsig_key_name?: string;
	tsig_algorithm?: TSIGAlgorithm;
	enabled: boolean;
	created_at?: string;
	last_used_at?: string;
	last_ip?: string;
	plaintext_token?: string;
	plaintext_tsig_secret?: string;
}

export type DNSPoolStrategy = 'WEIGHTED' | 'FAILOVER' | 'GEO_PROXIMITY' | string;

export interface DNSPoolEndpoint {
	id: string;
	address: string;
	weight?: number;
	priority?: number;
	region?: string;
	lat?: number;
	lon?: number;
	enabled: boolean;
}

export interface DNSPoolHealthCheck {
	protocol: '' | 'http' | 'https' | 'tcp' | string;
	path?: string;
	port?: number;
	host_header?: string;
	expected_status?: number;
	interval_seconds?: number;
	timeout_seconds?: number;
	failure_threshold?: number;
	tls_verify_mode?: OriginTLSVerifyMode;
}

export interface DNSPoolEndpointHealth {
	id: string;
	address: string;
	healthy: boolean;
	latency_ms?: number;
	last_checked?: string;
	last_error?: string;
}

export interface DNSPoolHealth {
	healthy_count: number;
	total_count: number;
	endpoints: DNSPoolEndpointHealth[];
}

export interface DNSPool {
	name: string;
	description?: string;
	strategy: DNSPoolStrategy;
	endpoints: DNSPoolEndpoint[];
	health_check?: DNSPoolHealthCheck | null;
	fallback_addresses?: string[];
	used_by?: string[];
	health?: DNSPoolHealth | null;
	created_at?: string;
	updated_at?: string;
}

export interface DNSZone {
	zone: string;
	primary_ns?: string;
	admin_email?: string;
	serial?: number;
	refresh?: number;
	retry?: number;
	expire?: number;
	min_ttl?: number;
	nameservers?: string[];
	nameserver_group?: string;
	default_ttl?: number;
	default_datacenter?: string;
	geo_routing_override?: GeoRoutingConfig | null;
	cname_flattening?: boolean;
	forward_rules?: DNSForwardRule[];
	secondary?: ZoneSecondaryConfig | null;
	transfer?: ZoneTransferConfig | null;
	rrl_override?: DNSRRLConfig | null;
	dnssec_enabled?: boolean;
	sovereignty?: EdgeSovereigntyPolicy | null;
	sovereignty_group_id?: string;
	effective_sovereignty?: EffectiveSovereigntySummary | null;
}

export interface GeoTarget {
	datacenter: string;
	ips?: string[];
	continents?: string[];
	countries?: string[];
}

export interface DYNARecord {
	targets?: GeoTarget[];
	fallback_ips?: string[];
}

export interface DNSRecord {
	id?: string;
	zone?: string;
	name: string;
	type: DNSRecordType | string;
	ttl: number;
	value?: string;
	priority?: number;
	exchange?: string;
	weight?: number;
	port?: number;
	target?: string;
	dyna?: DYNARecord;
	caa?: CAARecordData;
	svcb?: SVCBRecordData;
	tlsa?: TLSARecordData;
	sshfp?: SSHFPRecordData;
	auto_managed?: boolean;
}

export interface NameserverGroup {
	name: string;
	nameservers: string[];
	zones?: string[];
	warnings?: string[];
}

export interface GeoRoutingRule {
	continent?: string;
	country?: string;
	datacenter: string;
	priority?: number;
}

export interface GeoRoutingConfig {
	default_datacenter?: string;
	rules: GeoRoutingRule[];
}

// --- Certificates ---
export interface CertInfo {
	domain: string;
	sans?: string[];
	not_before?: string;
	not_after?: string;
	fingerprint?: string;
	issuer?: string;
	key_residency?: CertKeyResidency | null;
}

export interface CertRenewalLock {
	domain: string;
	node_id: string;
	acquired_at?: string;
	expires_at?: string;
}

// --- Global WAF ---
export interface WAFExclusion {
	domain: string;
	rule_ids?: number[];
	reason?: string;
}

export interface WAFConfig {
	global_enabled: boolean;
	default_paranoia_level: number;
	default_max_body_bytes?: number;
	exclusions: WAFExclusion[];
	custom_rules: string;
}

// --- Aurora Rules & Maps ---
export interface AuroraCondition {
	field: string;
	operator: string;
	value?: string;
	values?: string[];
	negate?: boolean;
}

export interface AuroraAction {
	type: string;
	[key: string]: unknown;
}

export interface AuroraRule {
	id?: string;
	name: string;
	enabled: boolean;
	priority: number;
	match_all?: boolean;
	conditions: AuroraCondition[];
	actions: AuroraAction[];
	description?: string;
}

export interface AuroraMap {
	id?: string;
	domain: string;
	name: string;
	entries: Record<string, string>;
}

// --- Flares / WASM ---
export interface FlareResourceLimits {
	max_execution_ms?: number;
	max_memory_mb?: number;
	max_subrequests?: number;
	max_subrequest_bytes?: number;
	max_kv_ops?: number;
	max_kv_value_bytes?: number;
	max_response_bytes?: number;
	max_log_bytes?: number;
	max_headers?: number;
	fetch_allowed_hosts?: string[];
	fetch_max_response_bytes?: number;
}

export interface FlareRoute {
	pattern: string;
	methods?: string[];
	priority?: number;
}

export interface FlareConfig {
	id: string;
	name: string;
	domain: string;
	routes: FlareRoute[];
	limits?: FlareResourceLimits;
	env?: Record<string, string>;
	enabled: boolean;
	deployed_at?: string;
	deployed_by?: string;
	checksum?: string;
	requires_body?: boolean;
	requires_raw_auth?: boolean;
	requires_web_socket?: boolean;
	max_ws_connections?: number;
	writes_aurora_kv?: boolean;
	writes_spark_kv?: boolean;
	writes_plasma_kv?: boolean;
	allowed_secrets?: string[];
}

// --- Nebula ---
export interface NebulaDeploymentSummary {
	manifest_hash: string;
	file_count: number;
	total_bytes: number;
	deployed_by?: string;
	deployed_at?: string;
	version_tag?: string;
	uploaded_from_edge?: string;
}

export interface NebulaStatus {
	enabled: boolean;
	overlay_mode?: string;
	spa_fallback_path?: string;
	bypass_path_prefixes?: string[];
	current_manifest?: string;
	deployment?: NebulaDeploymentSummary;
	retention?: { active_bytes: number; deprecated_bytes: number };
	error_pages?: Record<string, string>;
}

export interface NebulaSiteSummary {
	site_id: string;
	domain?: string;
	enabled: boolean;
	current_manifest?: string;
	file_count?: number;
	total_bytes?: number;
	deployed_at?: string;
}

export interface NebulaRetentionEntry {
	manifest_hash: string;
	deprecated_at?: string;
	total_bytes?: number;
	file_count?: number;
	version_tag?: string;
}

export interface NebulaHitEntry {
	path: string;
	count: number;
}

// --- Quasar ---
export interface QuasarBucketReplication {
	level?: string;
	min_copies?: number;
}

export interface QuasarBucket {
	id?: string;
	bucket_id?: string;
	name?: string;
	backend?: string;
	backend_type?: string;
	node_ids?: string[];
	replication?: QuasarBucketReplication;
	kek_hint?: string;
	endpoint?: string;
	region?: string;
	remote_bucket?: string;
	prefix?: string;
	created_at?: string;
	updated_at?: string;
	[key: string]: unknown;
}

export interface QuasarObjectMeta {
	key: string;
	size: number;
	content_type?: string;
	content_hash?: string;
	created_at?: string;
	custom_metadata?: Record<string, string>;
}

export interface QuasarClusterConfig {
	default_replication_level?: string;
	max_upload_bytes?: number;
	gc_interval_seconds?: number;
}

// --- Comet (Pull-Through Media Cache) ---
export interface CometProfile {
	name: string;
	description?: string;
	enabled: boolean;
	upstream_urls: string[];
	path_prefix?: string;
	strip_query?: boolean;
	max_object_bytes?: number;
	max_age_seconds?: number;
	client_cache_ttl_seconds?: number;
	negative_cache_ttl_seconds?: number;
	peer_shield_enabled?: boolean;
	shield_node_ids?: string[];
	allowed_content_types?: string[];
	custom_error_bodies?: Record<string, string>;
	upstream_timeout_seconds?: number;
	has_upstream_secret?: boolean;
	upstream_origin_secret?: string;
	clear_upstream_secret?: boolean;
	cors_allow_origins?: string[];
	domains?: string[];
	created_at?: string;
	updated_at?: string;
}

export interface CometNodeStats {
	node_id?: string;
	enabled?: boolean;
	hits: number;
	peer_hits: number;
	misses: number;
	neg_hits: number;
	errors: number;
	bytes_served: number;
	bytes_saved: number;
	cached_files: number;
	cached_bytes: number;
	max_bytes: number;
	max_files: number;
	evictions: number;
	hit_rate: number;
}

export interface CometPeerError {
	node_id: string;
	error: string;
}

export interface CometStats {
	node: string;
	totals: CometNodeStats;
	nodes?: CometNodeStats[];
	peer_errors?: CometPeerError[];
}

export interface CometPurgeRequest {
	profile?: string;
	path_prefix?: string;
}

export interface CometPurgeResponse {
	status: string;
	profile?: string;
	path_prefix?: string;
	purged_entries?: number;
	edges?: Record<string, string>;
}

// --- Nodes & Allowed Peers ---
export interface EdgeNode {
	id: string;
	location?: string;
	public_ip?: string;
	public_ipv6?: string;
	raft_address?: string;
	continent?: string;
	country?: string;
	joined_at?: string;
	draining?: boolean;
	healthy?: boolean;
	cache_max_bytes?: number;
	cache_max_entry_bytes?: number;
	cache_enabled?: TriState;
	log_level?: LogLevel;
	ipv6_egress_capable?: TriState;
	speed_probes_enabled?: TriState;
	webrtc_probes_enabled?: TriState;
	rum_collection_enabled?: TriState;
	fetch_proxy_enabled?: TriState;
	comet_cache_max_bytes?: number;
	comet_cache_max_files?: number;
	comet_enabled?: TriState;
	comet_shield_eligible?: TriState;
	tor_onion_eligible?: TriState;
}

export interface AllowedPeer {
	ip: string;
	label?: string;
	added_at?: string;
	added_by?: string;
}

export interface AllowedPeersListResponse {
	allowed_peers: AllowedPeer[];
	effective_ips: string[];
	leader_raft_address?: string;
}

// --- Settings, Users, API Keys ---
export interface GlobalSettings {
	admin_email: string;
	default_ttl: number;
	default_max_body_bytes: number;
	proxy_timeout_seconds: number;
	session_ttl_hours: number;
	admin_rate_limit: number;
	auth_lockout_threshold: number;
	auth_lockout_minutes: number;
	speed_probe_interval_seconds: number;
	health_check_interval_seconds: number;
	metrics_rollup_interval_seconds: number;
	webrtc_session_timeout_seconds: number;
	fetch_proxy_max_response_bytes: number;
	acme_staging: boolean;
	default_origin_tls_verify_mode?: OriginTLSVerifyMode;
	admin_host?: string;
	ns_domain?: string;
	probe_host?: string;
	fetch_proxy_allowed_hosts?: string[];
	geodns_health_check_enabled?: TriState;
	proxy_cache_enabled?: TriState;
	probe_inject_enabled?: TriState;
	default_comet_cache_max_bytes?: number;
	dns_rrl?: DNSRRLConfig | null;
	default_sovereignty?: EdgeSovereigntyPolicy | null;
	tor_exit_list_enabled?: TriState;
	tor_exit_list_url?: string;
	admin_require_mfa?: boolean;
	geodns_dyna_ttl?: number;
	geodns_max_ips_per_family?: number;
}

export interface AdminUser {
	username: string;
	role: 'admin' | 'operator' | string;
	allowed_domains: string[];
	created_at?: string;
	last_login?: string;
	locked_out?: boolean;
	lockout_until?: string;
	mfa_enabled?: boolean;
	totp_enabled?: boolean;
	passkey_count?: number;
}

export interface APIKey {
	key_id: string;
	owner: string;
	scopes?: string[];
	allowed_sites?: string[];
	allowed_halo_realms?: string[];
	description?: string;
	created_at?: string;
	last_used?: string;
	plaintext_key?: string;
	fetch_allowed_hosts?: string[];
	fetch_max_response_bytes?: number;
}

// --- Analytics, Security Telemetry & Mitigations ---
export interface ASNStat {
	asn: string;
	org?: string;
	requests: number;
	blocked?: number;
	challenged?: number;
	unique_ips?: number;
}

export interface JA4Stat {
	fingerprint: string;
	requests: number;
	blocked?: number;
	challenged?: number;
	sample_ua?: string;
	spoof_mismatch?: boolean;
	unique_ips?: number;
}

export interface SubnetStat {
	subnet: string;
	asn?: string;
	country?: string;
	requests: number;
	blocked?: number;
	challenged?: number;
}

export interface PathStat {
	path: string;
	requests: number;
	blocked?: number;
	challenged?: number;
	cache_hits?: number;
	cache_hit_pct?: number;
}

export interface DomainErrorStat {
	requests: number;
	err_4xx: number;
	err_5xx: number;
	status_codes?: Record<string, number>;
}

export interface ErrorSourceStat {
	domain: string;
	path: string;
	status_code: number;
	count: number;
	nodes?: string[];
}

export interface AnalyticsBucket {
	timestamp: number | string;
	requests?: number[]; // [2xx, 3xx, 4xx, 5xx]
	unique_visitors?: number;
	bytes_in?: number;
	bytes_out?: number;
	bytes_saved?: number;
	bytes_saved_ram?: number;
	bytes_saved_comet?: number;
	cache_hits?: number;
	cache_misses?: number;
	cache_bypasses?: number;
	comet_hits?: number;
	comet_peer_hits?: number;
	comet_misses?: number;
	waf_blocks?: number;
	shield_drops?: number;
	shield_ratelimits?: number;
	shield_challenges?: number;
	shield_pow_passed?: number;
	shield_pow_failed?: number;
	shield_auth_bypasses?: number;
	tor_exit_requests?: number;
	tor_onion_requests?: number;
	latency_p50_ms?: number;
	latency_p95_ms?: number;
	latency_p99_ms?: number;
	domains?: Record<string, number>;
	countries?: Record<string, number>;
	protocols?: Record<string, number>;
	tls_versions?: Record<string, number>;
	ua_classes?: Record<string, number>;
	headless_signals?: Record<string, number>;
	pow_solve_ms_p50?: number;
	pow_solve_ms_p95?: number;
	asns?: ASNStat[];
	ja4s?: JA4Stat[];
	subnets?: SubnetStat[];
	paths?: PathStat[];
	status_codes?: Record<string, number>;
	domain_errors?: Record<string, DomainErrorStat>;
	error_sources?: ErrorSourceStat[];
}

export interface AnalyticsSummary {
	total_requests: number;
	requests_by_class: number[]; // [2xx, 3xx, 4xx, 5xx]
	unique_visitors: number;
	unique_visitors_multi_day: boolean;
	bytes_in: number;
	bytes_out: number;
	bytes_saved: number;
	bytes_saved_ram: number;
	bytes_saved_comet: number;
	bandwidth_saved_pct: number;
	cache_hits: number;
	cache_misses: number;
	cache_bypasses: number;
	comet_hits: number;
	comet_peer_hits: number;
	comet_misses: number;
	cache_hit_pct: number;
	ram_hit_pct: number;
	comet_hit_pct: number;
	waf_blocks: number;
	shield_drops: number;
	shield_ratelimits: number;
	shield_challenges: number;
	err_4xx: number;
	err_4xx_non_418: number;
	err_5xx: number;
	error_rate_pct: number;
	latency_p50_ms: number;
	latency_p95_ms: number;
	latency_p99_ms: number;
	active_nodes: number;
	total_nodes: number;
	tor_exit_requests?: number;
	tor_onion_requests?: number;
	rum_samples?: number;
	rum_rtt_p50_ms?: number;
	rum_rtt_p95_ms?: number;
	rum_ttfb_p50_ms?: number;
	rum_ttfb_p95_ms?: number;
	rum_load_p50_ms?: number;
	rum_load_p95_ms?: number;
}

export interface AnalyticsNodeSummary {
	node_id: string;
	location?: string;
	country?: string;
	continent?: string;
	requests: number;
	unique_visitors: number;
	bytes_in: number;
	bytes_out: number;
	bytes_saved: number;
	cache_hits: number;
	cache_misses: number;
	comet_hits: number;
	comet_peer_hits: number;
	comet_misses: number;
	cache_hit_pct: number;
	err_4xx: number;
	err_5xx: number;
	latency_p50_ms: number;
	latency_p95_ms: number;
	latency_p99_ms: number;
	share_pct: number;
	rum_samples?: number;
	rtt_p50_ms?: number;
	rtt_p95_ms?: number;
	load_p50_ms?: number;
	load_p95_ms?: number;
}

export interface AnalyticsDomainSummary {
	domain: string;
	requests: number;
	unique_visitors: number;
	bytes_in: number;
	bytes_out: number;
	bytes_saved: number;
	cache_hits: number;
	cache_misses: number;
	comet_hits: number;
	comet_peer_hits: number;
	comet_misses: number;
	cache_hit_pct: number;
	err_4xx: number;
	err_5xx: number;
	error_rate_pct: number;
	latency_p50_ms: number;
	latency_p95_ms: number;
	share_pct: number;
}

export interface AnalyticsCountryNodeShare {
	node_id: string;
	requests: number;
	share_pct: number;
}

export interface AnalyticsCountryStat {
	country: string;
	continent: string;
	requests: number;
	share_pct: number;
	latency_p50_ms?: number;
	latency_p95_ms?: number;
	hit_latency_p50_ms?: number;
	hit_latency_p95_ms?: number;
	miss_latency_p50_ms?: number;
	miss_latency_p95_ms?: number;
	serving_nodes?: AnalyticsCountryNodeShare[];
	rum_samples?: number;
	rtt_p50_ms?: number;
	rtt_p95_ms?: number;
	ttfb_p50_ms?: number;
	ttfb_p95_ms?: number;
	load_p50_ms?: number;
	load_p95_ms?: number;
}

export interface AnalyticsContinentStat {
	continent: string;
	requests: number;
	share_pct: number;
}

export interface AnalyticsLatencyBin {
	label: string;
	le_ms: number;
	count: number;
}

export interface AnalyticsPeerError {
	node_id: string;
	error: string;
}

export interface AnalyticsReport {
	from: string;
	to: string;
	tier: number;
	node: string;
	domain: string;
	summary: AnalyticsSummary;
	buckets: AnalyticsBucket[];
	nodes: AnalyticsNodeSummary[];
	domains: AnalyticsDomainSummary[];
	countries: AnalyticsCountryStat[];
	continents: AnalyticsContinentStat[];
	asns: ASNStat[];
	paths: PathStat[];
	status_codes: Record<string, number>;
	domain_errors: Record<string, DomainErrorStat>;
	error_sources: ErrorSourceStat[];
	protocols: Record<string, number>;
	tls_versions: Record<string, number>;
	latency_histogram: AnalyticsLatencyBin[];
	peer_errors?: AnalyticsPeerError[];
}

export interface AnalyticsResponse {
	buckets?: AnalyticsBucket[];
	total_requests?: number;
	bytes_in?: number;
	bytes_out?: number;
	cache_hits?: number;
	cache_misses?: number;
	cache_bypasses?: number;
	waf_blocks?: number;
	shield_drops?: number;
	shield_ratelimits?: number;
	shield_challenges?: number;
	shield_pow_passed?: number;
	shield_pow_failed?: number;
	shield_auth_bypasses?: number;
	domains?: Record<string, number>;
	countries?: Record<string, number>;
	protocols?: Record<string, number>;
	paths?: PathStat[];
	status_codes?: Record<string, number>;
	domain_errors?: Record<string, DomainErrorStat>;
	error_sources?: ErrorSourceStat[];
}

export interface SecurityEvent {
	timestamp: string;
	node_id?: string;
	domain: string;
	client_ip?: string;
	subnet?: string;
	asn?: string;
	asn_org?: string;
	country?: string;
	method?: string;
	path?: string;
	protocol?: string;
	status_code: number;
	action: string;
	reason?: string;
	rule_id?: string;
	ja4?: string;
	user_agent?: string;
	ua_class?: string;
	spoof_mismatch?: boolean;
	mismatch_flags?: string[];
	headless_score?: number;
	headless_signals?: string[];
	pow_solve_ms?: number;
}

export interface SecuritySummary {
	from?: string;
	to?: string;
	node?: string;
	domain?: string;
	total_requests: number;
	waf_blocks: number;
	shield_drops: number;
	shield_ratelimits: number;
	shield_challenges: number;
	shield_pow_passed: number;
	shield_pow_failed: number;
	shield_auth_bypasses: number;
	pow_solve_ms_p50?: number;
	pow_solve_ms_p95?: number;
	protocols?: Record<string, number>;
	ua_classes?: Record<string, number>;
	headless_signals?: Record<string, number>;
	top_asns?: ASNStat[];
	top_ja4s?: JA4Stat[];
	top_subnets?: SubnetStat[];
	top_paths?: PathStat[];
	top_countries?: Record<string, number>;
	top_domains?: Record<string, number>;
}

export interface MitigationRule {
	id: string;
	domain?: string;
	match_type: 'asn' | 'ja4' | 'subnet' | 'ip' | 'country' | 'ua_class' | string;
	match_value: string;
	action: 'drop' | 'ratelimit' | 'challenge' | 'bump_pow' | string;
	pow_bonus?: number;
	expires_at?: string;
	reason?: string;
	created_by?: string;
	created_at?: string;
}

export interface AuditEntry {
	id?: string;
	timestamp: string;
	user?: string;
	actor?: string;
	action: string;
	resource?: string;
	result: string;
	source_ip?: string;
	key_id?: string;
	detail?: string;
}

export interface AuditResponse {
	entries: AuditEntry[];
	total: number;
	limit: number;
	offset: number;
}

// --- Edge CORS Policy ---
export interface CORSRule {
	id?: string;
	path_prefix: string;
	allow_origins: string[];
	allow_methods: string[];
	allow_headers?: string[];
	expose_headers?: string[];
	allow_credentials?: boolean;
	max_age_seconds?: number;
	handle_preflight?: boolean;
	inject_on_edge_errors?: boolean;
}

export interface DomainCORSPolicy {
	enabled: boolean;
	learning_mode: boolean;
	rules: CORSRule[];
}

export interface LearnedCORSObservation {
	path_prefix: string;
	allow_origins: string[];
	allow_methods: string[];
	allow_headers?: string[];
	expose_headers?: string[];
	allow_credentials: boolean;
	max_age_seconds: number;
	hits: number;
	sample_paths?: string[];
	last_seen: number;
	node_ids?: string[];
}

export interface CORSPeerError {
	node_id: string;
	error: string;
}

export interface LearnedCORSResponse {
	observations: LearnedCORSObservation[];
	peer_errors?: Array<CORSPeerError | string>;
}

export interface CORSBakeResponse {
	policy: DomainCORSPolicy;
	baked_count: number;
}

// --- Global Fleet Speed Probes ---
export interface SpeedEdgeSample {
	latency_ms: number;
	packet_loss_pct?: number;
	quality?: string;
	target?: string;
}

export interface SpeedCountryEntry {
	code: string;
	name: string;
	capital?: string;
	continent: string;
	lat?: number;
	lon?: number;
	best_edge?: string;
	best_latency_ms?: number;
	best_quality?: string;
	reachable_edges?: number;
	total_edges?: number;
	by_edge: Record<string, SpeedEdgeSample>;
}

export interface SpeedEdgeSummary {
	edge: string;
	generated_at?: string;
	total: number;
	reachable: number;
	excellent?: number;
	good?: number;
	poor?: number;
	median_latency_ms?: number;
}

export interface SpeedFleetSummary {
	total_countries: number;
	reachable_countries: number;
	total_edges: number;
	reporting_edges: number;
	global_median_ms?: number;
	coverage_gaps: number;
}

export interface FleetSpeedReport {
	generated_at?: string;
	domain?: string;
	sovereignty_applied?: boolean;
	excluded_edges?: string[];
	edges: SpeedEdgeSummary[];
	countries: SpeedCountryEntry[];
	summary: SpeedFleetSummary;
	peer_errors?: Array<{ node_id: string; error: string }>;
}
