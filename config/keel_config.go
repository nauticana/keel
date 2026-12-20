package config

import (
	"fmt"
	"regexp"
	"time"
)

var domainLabel = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

const maxDomainChallengeAttempts = 32766 // leaves one SMALLINT value for the exhausted state

const (
	http_api_port                 = "http_api_port"
	https_port                    = "https_port"
	tls_cert                      = "tls_cert"
	tls_key                       = "tls_key"
	max_tls_version               = "max_tls_version"
	metrics_addr                  = "metrics_addr"
	session_timeout               = "session_timeout"
	refresh_token_ttl             = "refresh_token_ttl"
	access_revocation_cache_ttl   = "access_revocation_cache_ttl"
	otp_ttl_seconds               = "otp_ttl_seconds"
	mail_mode                     = "mail_mode"
	smtp_host                     = "smtp_host"
	smtp_port                     = "smtp_port"
	smtp_user                     = "smtp_user"
	smtp_from                     = "smtp_from"
	cors_origin                   = "cors_origin"
	google_client_id              = "google_client_id"
	apple_client_id               = "apple_client_id"
	apple_team_id                 = "apple_team_id"
	apple_key_id                  = "apple_key_id"
	apple_key_secret              = "apple_key_secret"
	oauth_issuer                  = "oauth_issuer"
	oauth_jwks_url                = "oauth_jwks_url"
	oauth_audience                = "oauth_audience"
	oauth_resource                = "oauth_resource"
	oauth_resources               = "oauth_resources"
	oauth_scopes_supported        = "oauth_scopes_supported"
	oauth_as_mode                 = "oauth_as_mode"
	oauth_signing_key_secret      = "oauth_signing_key_secret"
	oauth_access_token_ttl        = "oauth_access_token_ttl"
	oauth_refresh_token_ttl       = "oauth_refresh_token_ttl"
	oauth_code_ttl                = "oauth_code_ttl"
	oauth_max_pending_clients     = "oauth_max_pending_clients"
	oauth_max_auth_redirects      = "oauth_max_auth_redirects"
	oauth_replace_same_app_grant  = "oauth_replace_same_app_grant"
	oauth_max_grants_per_user     = "oauth_max_grants_per_user"
	oauth_redirect_hosts          = "oauth_redirect_hosts"
	oauth_client_purge_age        = "oauth_client_purge_age"
	outbound_max_redirects        = "outbound_max_redirects"
	outbound_max_rps              = "outbound_max_rps"
	outbound_max_pages            = "outbound_max_pages"
	outbound_max_items            = "outbound_max_items"
	telephony_max_body_bytes      = "telephony_max_body_bytes"
	telephony_signature_tolerance = "telephony_signature_tolerance"
	outbound_max_response_size    = "outbound_max_response_size"
	trusted_proxy_cidr            = "trusted_proxy_cidr"
	api_key_max_per_partner       = "api_key_max_per_partner"
	notify_new_device_signin      = "notify_new_device_signin"
	stepup_new_device             = "stepup_new_device"
	second_factor_all_methods     = "second_factor_all_methods"
	max_sessions_per_user         = "max_sessions_per_user"
	request_id_header             = "request_id_header"
	nats_url                      = "nats_url"
	nats_name                     = "nats_name"
	nats_creds_secret             = "nats_creds_secret"
	storage_mode                  = "storage_mode"
	storage_bucket                = "storage_bucket"
	s3_endpoint                   = "s3_endpoint"
	storage_credential_secret     = "storage_credential_secret"
	dms_max_bytes                 = "dms_max_bytes"
	scan_mode                     = "scan_mode"
	scan_addr                     = "scan_addr"
	extract_mode                  = "extract_mode"
	extract_max_bytes             = "extract_max_bytes"
	extract_ocr_max_pages         = "extract_ocr_max_pages"
	storage_public_base_url       = "storage_public_base_url"
	storage_account_url           = "storage_account_url"
	storage_region                = "storage_region"
	storage_clock_skew            = "storage_clock_skew"
	messaging_mode                = "messaging_mode"
	max_request_size              = "max_request_size"
	http_read_timeout             = "http_read_timeout"
	http_write_timeout            = "http_write_timeout"
	http_idle_timeout             = "http_idle_timeout"
	http_max_header_values        = "http_max_header_values"
	hc_port                       = "hc_port"
	debug_port                    = "debug_port"
	push_mode                     = "push_mode"
	apns_key_id                   = "apns_key_id"
	apns_team_id                  = "apns_team_id"
	apns_bundle_id                = "apns_bundle_id"
	apns_key_secret               = "apns_key_secret"
	apns_sandbox                  = "apns_sandbox"
	apns_token_ttl                = "apns_token_ttl"
	redis_url                     = "redis_url"
	valkey_url                    = "valkey_url"
	valkey_cluster                = "valkey_cluster"
	sms_provider                  = "sms_provider"
	sms_service_sid               = "sms_service_sid"
	payout_provider               = "payout_provider"
	payout_return_url             = "payout_return_url"
	payout_webhook_url            = "payout_webhook_url"
	airwallex_api_base            = "airwallex_api_base"
	airwallex_transfer_method     = "airwallex_transfer_method"
	airwallex_transfer_reason     = "airwallex_transfer_reason"
	wise_api_base                 = "wise_api_base"
	wise_profile_id               = "wise_profile_id"
	sqs_ack_deadline              = "sqs_ack_deadline"
	sqs_nack_backoff_seconds      = "sqs_nack_backoff_seconds"
	nats_backoff                  = "nats_backoff"
	nats_connect_timeout          = "nats_connect_timeout"
	nats_fetch_timeout            = "nats_fetch_timeout"
	nats_ack_wait                 = "nats_ack_wait"
	nats_max_deliver              = "nats_max_deliver"
	nats_max_ack_pending          = "nats_max_ack_pending"
	smtp_dial_timeout             = "smtp_dial_timeout"
	smtp_deadline                 = "smtp_deadline"
	quota_cache_ttl               = "quota_cache_ttl"
	oauth_jwks_cache_ttl          = "oauth_jwks_cache_ttl"
	social_jwks_cache_ttl         = "social_jwks_cache_ttl"
	oauth_state_ttl_seconds       = "oauth_state_ttl_seconds"
	oauth_connect_lease_seconds   = "oauth_connect_lease_seconds"
	oauth_access_token_cache_ttl  = "oauth_access_token_cache_ttl"
	otp_token_ttl                 = "otp_token_ttl"
	social_nonce_ttl              = "social_nonce_ttl"
	registration_confirmation_ttl = "registration_confirmation_ttl"
	staff_invite_ttl              = "staff_invite_ttl"
	max_registration_attempts     = "max_registration_attempts"
	verify_2fa_window             = "verify_2fa_window"
	verify_2fa_per_ip             = "verify_2fa_per_ip"
	otp_send_window               = "otp_send_window"
	otp_send_per_contact          = "otp_send_per_contact"
	otp_send_per_ip               = "otp_send_per_ip"
	human_verifier_mode           = "human_verifier_mode"
	human_verifier_secret         = "human_verifier_secret"
	human_verifier_timeout        = "human_verifier_timeout"
	human_verifier_min_score      = "human_verifier_min_score"
	human_verifier_action         = "human_verifier_action"
	human_verifier_hostnames      = "human_verifier_hostnames"
	max_list_page_size            = "max_list_page_size"
	default_list_page_size        = "default_list_page_size"
	max_export_rows               = "max_export_rows"
	post_write_timeout            = "post_write_timeout"
	stripe_webhook_tolerance      = "stripe_webhook_tolerance"
	stripe_max_retries            = "stripe_max_retries"
	webhook_claim_lease_seconds   = "webhook_claim_lease_seconds"
	default_outbound_timeout      = "default_outbound_timeout"
	snowflake_state_persist_ms    = "snowflake_state_persist_ms"
	memory_cache_sweep_interval   = "memory_cache_sweep_interval"
	memory_cache_max_entries      = "memory_cache_max_entries"
	default_commission_rate_bp    = "default_commission_rate_bp"
	commission_hold_days          = "commission_hold_days"
	agency_payout_min_minor       = "agency_payout_min_minor"
	domain_challenge_ttl          = "domain_challenge_ttl"
	domain_code_ttl               = "domain_code_ttl"
	domain_challenge_attempts     = "domain_challenge_attempts"
	idempotency_window            = "idempotency_window"
	websocket_ticket_ttl          = "websocket_ticket_ttl"
	upload_read_timeout           = "upload_read_timeout"
	signin_handoff_ttl            = "signin_handoff_ttl"
	sso_max_document_size         = "sso_max_document_size"
	sso_metadata_max_stale        = "sso_metadata_max_stale"
	sso_connection_cache_size     = "sso_connection_cache_size"
	scim_max_active_tokens        = "scim_max_active_tokens"
	scim_token_max_days           = "scim_token_max_days"
	scim_max_group_members        = "scim_max_group_members"
	scim_max_patch_operations     = "scim_max_patch_operations"
	domain_challenge_cooldown     = "domain_challenge_cooldown"
	domain_recheck_interval       = "domain_recheck_interval"
	domain_recheck_grace          = "domain_recheck_grace"
	domain_identity_max_age       = "domain_identity_max_age"
	domain_verification_label     = "domain_verification_label"
)

var _ ApplicationConfig = (*KeelConfig)(nil)

// KeelConfig holds keel's repository-owned runtime configuration.
type KeelConfig struct {
	AbstractConfig
	// Name               data type        name in database              default            description
	HttpApiPort                 int           // http_api_port                 8080               HTTP server port
	HTTPSPort                   int           // https_port                    443                HTTPS server port
	TLSCert                     string        // tls_cert                      ""                 TLS certificate file path
	TLSKey                      string        // tls_key                       ""                 TLS private key file path
	MaxTLSVersion               string        // max_tls_version               none               TLS policy: none | tls10 | tls11 | tls12 | tls13
	MetricsAddr                 string        // metrics_addr                  ""                 Prometheus /metrics listen address; empty disables
	SessionTimeout              int           // session_timeout               300                Session timeout in seconds
	RefreshTokenTTL             time.Duration // refresh_token_ttl             2592000            Login refresh-token lifetime (seconds)
	AccessRevocationCacheTTL    time.Duration // access_revocation_cache_ttl   30                 How long a node trusts its cached access-token revocation cutoff; 0 reads it on every request
	OTPTTLSeconds               int           // otp_ttl_seconds               300                OTP code time-to-live in seconds
	MailMode                    string        // mail_mode                     smtp               Mail delivery mode: smtp or api
	SmtpHost                    string        // smtp_host                     smtp.gmail.com     SMTP server host
	SmtpPort                    int           // smtp_port                     587                SMTP server port
	SmtpUser                    string        // smtp_user                     ""                 SMTP username
	SmtpFrom                    string        // smtp_from                     ""                 SMTP sender email address
	CORSOrigin                  string        // cors_origin                   ""                 Allowed CORS origin
	GoogleClientID              string        // google_client_id              ""                 Google OAuth client id; set it to enable Google sign-in
	AppleClientID               string        // apple_client_id               ""                 Apple Sign-In client id; set it to enable Apple sign-in
	AppleTeamID                 string        // apple_team_id                 ""                 Apple developer team id that signs the Sign in with Apple client secret
	AppleKeyID                  string        // apple_key_id                  ""                 Sign in with Apple key id (.p8 key)
	AppleKeySecret              string        // apple_key_secret              apple_key          Secret name holding the Sign in with Apple .p8 PEM
	OAuthIssuer                 string        // oauth_issuer                  ""                 OAuth 2.1 AS issuer URL trusted by the resource-server validator
	OAuthJWKSURL                string        // oauth_jwks_url                ""                 JWKS URL used to verify access-token signatures
	OAuthAudience               string        // oauth_audience                ""                 Expected access-token audience (RFC 8707)
	OAuthResource               string        // oauth_resource                ""                 Canonical resource URL advertised in protected-resource metadata
	OAuthResources              string        // oauth_resources               ""                 CSV of additional valid RFC 8707 resource indicators
	OAuthScopesSupported        string        // oauth_scopes_supported        ""                 Comma-separated scopes advertised in protected-resource metadata
	OAuthASMode                 string        // oauth_as_mode                 local              OAuth 2.1 AS provider: local | external | disabled
	OAuthSigningKeySecret       string        // oauth_signing_key_secret      ""                 Secret NAME holding the RS256 signing key PEM for the local AS
	OAuthAccessTokenTTL         time.Duration // oauth_access_token_ttl        3600               Access-token lifetime (seconds)
	OAuthRefreshTokenTTL        time.Duration // oauth_refresh_token_ttl       2592000            Refresh-token lifetime (seconds, default 30 days)
	OAuthCodeTTL                time.Duration // oauth_code_ttl                60                 Authorization-code lifetime (seconds)
	OAuthMaxPendingClients      int           // oauth_max_pending_clients     0                  Maximum pending open registrations; 0 is unbounded
	OAuthMaxAuthRedirects       int           // oauth_max_auth_redirects      2                  Max /authorize→login bounces before 508
	OAuthReplaceSameAppGrant    bool          // oauth_replace_same_app_grant  true               A new grant revokes the user's grants to other clients sharing its redirect host
	OAuthMaxGrantsPerUser       int           // oauth_max_grants_per_user     10                 Live OAuth grants a user may hold; 0 is unbounded
	OAuthRedirectHosts          string        // oauth_redirect_hosts          ""                 CSV of hosts open registration may redirect to besides loopback
	OAuthClientPurgeAge         time.Duration // oauth_client_purge_age        86400              Age after which registration deletes an open registration that never authorized (seconds, min 60; 0 = default)
	OutboundMaxRedirects        int           // outbound_max_redirects        10                 Max redirects the shared outbound HTTP client follows
	OutboundMaxRPS              float64       // outbound_max_rps              0                  Global rate cap on the shared outbound HTTP client (0 = unlimited)
	OutboundMaxPages            int           // outbound_max_pages            50                 Most pages a provider API client follows in one paged read
	OutboundMaxItems            int           // outbound_max_items            50000              Most items a provider API client collects in one paged read
	TelephonyMaxBodyBytes       int64         // telephony_max_body_bytes      65536              Largest inbound telephony webhook body (bytes)
	TelephonySignatureTolerance time.Duration // telephony_signature_tolerance 300                Replay window for a timestamped telephony webhook signature (seconds)
	APIKeyMaxPerPartner         int           // api_key_max_per_partner       20                 Usable API keys a partner may hold; 0 is unbounded
	NotifyNewDeviceSignin       bool          // notify_new_device_signin      true               Notify the user of a sign-in from a device not seen before
	StepUpNewDevice             bool          // stepup_new_device             false              A user without 2FA confirms a new-device sign-in with an emailed code
	SecondFactorAllMethods      bool          // second_factor_all_methods     false              A user with 2FA passes the second step after a one-time-code or social sign-in too
	MaxSessionsPerUser          int           // max_sessions_per_user         0                  Live sign-in sessions a user may hold, the oldest ending first; 0 is unbounded
	TrustedProxyCIDR            string        // trusted_proxy_cidr            ""                 CSV of CIDRs whose forwarded-for headers are honored
	RequestIDHeader             string        // request_id_header             X-Request-Id       Correlation-id header, adopted from trusted proxies and set on every response; empty disables it
	NatsURL                     string        // nats_url                      ""                 NATS server URL
	NatsName                    string        // nats_name                     ""                 NATS client name surfaced in NATS observability
	NatsCredsSecret             string        // nats_creds_secret             ""                 Secret NAME holding the NATS .creds file content (Synadia Cloud); empty = no creds
	StorageMode                 string        // storage_mode                  ""                 Object storage: s3, gcs, azure or file
	StorageBucket               string        // storage_bucket                ""                 Default object-storage bucket
	S3Endpoint                  string        // s3_endpoint                   ""                 S3-compatible endpoint override
	StorageCredentialSecret     string        // storage_credential_secret     ""                 Secret NAME holding the storage credential (s3 JSON, gcs service-account JSON, azure account key); empty = ambient chain
	DmsMaxBytes                 int64         // dms_max_bytes                 104857600          Largest document component the dms core buffers (bytes)
	ScanMode                    string        // scan_mode                     none               Content scanner: none | clamd
	ScanAddr                    string        // scan_addr                     ""                 clamd host:port
	ExtractMode                 string        // extract_mode                  native             Text extractor: native | gcp_vision
	ExtractMaxBytes             int64         // extract_max_bytes             67108864           Largest decompressed document part or extracted text (bytes)
	ExtractOCRMaxPages          int           // extract_ocr_max_pages         100                Most pages of one document sent to OCR, more fail with ErrTooLarge; 0 = 100
	StoragePublicBaseURL        string        // storage_public_base_url       ""                 Public base URL for ObjectStorage.PublicURL
	StorageAccountURL           string        // storage_account_url           ""                 Azure Blob service endpoint
	StorageRegion               string        // storage_region                ""                 S3 region or GCS location; empty = provider default chain (R2: auto)
	MessagingMode               string        // messaging_mode                ""                 Messaging: noop, gcp, aws or nats (empty = error)
	OutboundMaxResponseSize     int64         // outbound_max_response_size    16777216           Response body cap for common.RequestJSON (bytes)
	MaxRequestSize              int64         // max_request_size              16777216           Maximum request body size (bytes)
	HttpReadTimeout             int           // http_read_timeout             15                 HTTP read timeout in seconds
	HttpWriteTimeout            int           // http_write_timeout            30                 HTTP write timeout in seconds
	HttpMaxHeaderValues         int           // http_max_header_values        500                Most header values per request; 0 = default
	HttpIdleTimeout             int           // http_idle_timeout             120                HTTP idle timeout in seconds
	HCPort                      int           // hc_port                       0                  Health check port override for workers
	DebugPort                   int           // debug_port                    0                  Loopback port of the /debug/pprof profiles; 0 disables
	PushMode                    string        // push_mode                     noop               Push provider: noop, fcm, apns or fcm,apns
	APNsKeyID                   string        // apns_key_id                   ""                 APNs auth key id (.p8 key)
	APNsTeamID                  string        // apns_team_id                  ""                 Apple developer team id
	APNsBundleID                string        // apns_bundle_id                ""                 iOS app bundle id (apns-topic)
	APNsKeySecret               string        // apns_key_secret               apns_key           Secret name holding the .p8 PEM
	APNsSandbox                 bool          // apns_sandbox                  false              Use the APNs sandbox host
	APNsTokenTTL                time.Duration // apns_token_ttl                3000               APNs provider-token reuse window (seconds, Apple caps at 3600)
	RedisURL                    string        // redis_url                     ""                 Single-node Redis connection (password in redis_password secret)
	ValkeyURL                   string        // valkey_url                    ""                 Valkey connection (password in valkey_password secret)
	ValkeyCluster               bool          // valkey_cluster                false              Use Redis-Cluster protocol
	SMSProvider                 string        // sms_provider                  twilio             SMS provider: twilio | telnyx | quo (empty disables SMS)
	SMSServiceSID               string        // sms_service_sid               ""                 SMS sender: Twilio Messaging Service SID (MG...), Telnyx Messaging Profile ID or Quo number id (PN...)/E.164
	PayoutProvider              string        // payout_provider               AW                 Payout provider code: AW | SC | WI
	PayoutReturnURL             string        // payout_return_url             ""                 Deep-link the payout provider redirects back to after KYC
	PayoutWebhookURL            string        // payout_webhook_url            ""                 Public host the payout provider sends webhook events to
	AirwallexAPIBase            string        // airwallex_api_base            https://api-demo.airwallex.com  Airwallex REST API base URL
	AirwallexXferMethod         string        // airwallex_transfer_method     LOCAL              Airwallex payout rail: LOCAL | SWIFT
	AirwallexXferReason         string        // airwallex_transfer_reason     professional_business_services  Airwallex documented transfer reason code
	WiseAPIBase                 string        // wise_api_base                 https://api.sandbox.transferwise.tech  Wise Platform REST API base URL
	WiseProfileID               string        // wise_profile_id               ""                 Wise platform profile id (numeric)
	SqsAckDeadline              time.Duration // sqs_ack_deadline              10                 SQS ack/visibility window per message
	SqsNackBackoffSeconds       int           // sqs_nack_backoff_seconds      30                 Redelivery delay after Nak
	NatsBackoff                 time.Duration // nats_backoff                  5                  Wait between Nak and redelivery
	NatsConnectTimeout          time.Duration // nats_connect_timeout          10                 NATS initial dial/handshake cap
	NatsFetchTimeout            time.Duration // nats_fetch_timeout            2                  JetStream fetch wait
	NatsAckWait                 time.Duration // nats_ack_wait                 30                 Consumer ack-wait before redelivery
	NatsMaxDeliver              int           // nats_max_deliver              3                  Max redelivery attempts
	NatsMaxAckPending           int           // nats_max_ack_pending          256                In-flight unacked message cap
	SmtpDialTimeout             time.Duration // smtp_dial_timeout             10                 SMTP connect timeout
	SmtpDeadline                time.Duration // smtp_deadline                 30                 Overall SMTP send deadline
	QuotaCacheTTL               time.Duration // quota_cache_ttl               3600               Quota lookup cache expiry
	OAuthJWKSCacheTTL           time.Duration // oauth_jwks_cache_ttl          3600               OAuth JWKS cache expiry
	SocialJWKSCacheTTL          time.Duration // social_jwks_cache_ttl         3600               Google/Apple JWKS cache expiry
	OAuthStateTTLSeconds        int           // oauth_state_ttl_seconds       600                authorize->callback round-trip window (sec)
	OAuthAccessTokenCacheTTL    time.Duration // oauth_access_token_cache_ttl  300                In-process reuse of a minted connection access token (sec); 0 mints on every ResolveAccess
	OAuthConnectLeaseSeconds    int           // oauth_connect_lease_seconds   300                Credential refresh lease duration (sec)
	OTPTokenTTL                 time.Duration // otp_token_ttl                 300                OTP token validity window
	SocialNonceTTL              time.Duration // social_nonce_ttl              600                Social-login nonce validity
	RegistrationConfirmationTTL time.Duration // registration_confirmation_ttl 900                Registration confirmation-code validity
	StaffInviteTTL              time.Duration // staff_invite_ttl              604800             Staff invitation link validity
	MaxRegistrationAttempts     int           // max_registration_attempts     5                  Confirmation-code guess cap
	Verify2FAWindow             time.Duration // verify_2fa_window             600                2FA verify rate-limit window
	Verify2FAPerIP              int           // verify_2fa_per_ip             20                 2FA verify attempts per IP
	OTPSendWindow               time.Duration // otp_send_window               600                OTP send rate-limit window
	OTPSendPerContact           int           // otp_send_per_contact          3                  OTP sends per phone/email per window; 0 disables
	OTPSendPerIP                int           // otp_send_per_ip               10                 OTP sends per client IP per window; 0 disables
	HumanVerifierMode           string        // human_verifier_mode           noop               Human check on registration sends: noop | turnstile | hcaptcha | recaptcha | recaptcha_v3
	HumanVerifierSecret         string        // human_verifier_secret         human_verifier     Secret name holding the provider secret key
	StorageClockSkew            time.Duration // storage_clock_skew            300                Azure SAS start backdate for clock skew (seconds, 0-3600); 0 = default
	HumanVerifierTimeout        time.Duration // human_verifier_timeout        5                  Provider siteverify call deadline (seconds); 0 = default
	HumanVerifierMinScore       float64       // human_verifier_min_score      0.5                reCAPTCHA v3 lowest passing score (0-1]; 0 = default
	HumanVerifierAction         string        // human_verifier_action         signup             reCAPTCHA v3 action the sign-up client executes
	HumanVerifierHostnames      string        // human_verifier_hostnames      ""                 CSV of hostnames a challenge token may come from (empty = any)
	MaxListPageSize             int           // max_list_page_size            1000               List page-size clamp
	DefaultListPageSize         int           // default_list_page_size        100                Default list page size
	MaxExportRows               int           // max_export_rows               10000              Rows one generic-REST CSV export returns at most (1-1000000); 0 = default
	PostWriteTimeout            time.Duration // post_write_timeout            10                 Post-response write timeout
	StripeWebhookTolerance      time.Duration // stripe_webhook_tolerance      300                Stripe webhook timestamp tolerance
	StripeMaxRetries            int           // stripe_max_retries            3                  Stripe API retry count (429/5xx)
	WebhookClaimLeaseSeconds    int           // webhook_claim_lease_seconds   900                Payment-webhook claim lease (sec); must exceed the slowest dispatch or a live claim is redispatched
	DefaultOutboundTimeout      time.Duration // default_outbound_timeout      30                 Default outbound HTTP client timeout
	SnowflakeStatePersistMs     int64         // snowflake_state_persist_ms    1000               Snowflake state-persist cadence (ms)
	MemoryCacheSweepInterval    time.Duration // memory_cache_sweep_interval   60                 In-memory cache expiry sweep interval
	MemoryCacheMaxEntries       int           // memory_cache_max_entries      100000             In-memory cache key cap; 0 disables the cap. Once full the least-recently-used key is evicted
	DefaultCommissionRateBP     int           // default_commission_rate_bp    2000               Program agency commission rate (2000 = 20.00%)
	CommissionHoldDays          int           // commission_hold_days          14                 Refund/dispute hold before an earning becomes payable
	AgencyPayoutMinMinor        int64         // agency_payout_min_minor       2500               Minimum net agency payout; smaller balances roll forward
	DomainChallengeTTL          time.Duration // domain_challenge_ttl          86400              Validity of a DNS or HTTP domain verification challenge
	DomainCodeTTL               time.Duration // domain_code_ttl               900                Validity of an emailed domain verification code
	DomainChallengeAttempts     int           // domain_challenge_attempts     5                  Confirmation tries per domain challenge
	DomainChallengeCooldown     time.Duration // domain_challenge_cooldown     60                 Minimum gap before a domain challenge is issued again
	DomainRecheckInterval       time.Duration // domain_recheck_interval       86400              Age after which current domain evidence is re-checked
	DomainRecheckGrace          time.Duration // domain_recheck_grace          259200             How long failing domain evidence stays current before it lapses
	DomainIdentityMaxAge        time.Duration // domain_identity_max_age       604800             How long identity evidence counts after its last passed check
	DomainVerificationLabel     string        // domain_verification_label     domain-verification  DNS TXT value prefix and HTTP file name of domain challenges
	IdempotencyWindow           time.Duration // idempotency_window            86400              How long a response is replayed to a request repeating its Idempotency-Key (3600-604800)
	WebSocketTicketTTL          time.Duration // websocket_ticket_ttl          30                 Validity of a single-use WebSocket connection ticket (5-300)
	UploadReadTimeout           time.Duration // upload_read_timeout           60                 Time allowed to read the body of a StorageHandler upload (1-3600)
	SigninHandoffTTL            time.Duration // signin_handoff_ttl            300                Validity of a single-use sign-in handoff or test-launch code
	SSOMaxDocumentSize          int64         // sso_max_document_size         1048576            Largest identity provider document read: callback body, SAML response or metadata (bytes)
	SSOMetadataMaxStale         time.Duration // sso_metadata_max_stale        86400              How long cached identity provider discovery serves while the issuer is unreachable
	SSOConnectionCacheSize      int           // sso_connection_cache_size     1024               Connections whose parsed identity provider settings each node caches
	SCIMMaxActiveTokens         int           // scim_max_active_tokens        5                  Active provisioning tokens a partner may hold
	SCIMTokenMaxDays            int           // scim_token_max_days           3650               Longest provisioning token lifetime (days)
	SCIMMaxGroupMembers         int           // scim_max_group_members        10000              Members a provisioned group may list or receive in one request
	SCIMMaxPatchOperations      int           // scim_max_patch_operations     1000               Operations in one provisioning PATCH request
}

// Apply parses Keel's flags; a missing catalog row aborts the load.
func (c *KeelConfig) Apply(m ConfigRows) error {
	c.HttpApiPort = c.Int(m, http_api_port)
	c.HTTPSPort = c.Int(m, https_port)
	c.TLSCert = c.String(m, tls_cert)
	c.TLSKey = c.String(m, tls_key)
	c.MaxTLSVersion = c.String(m, max_tls_version)
	c.MetricsAddr = c.String(m, metrics_addr)
	c.SessionTimeout = c.Int(m, session_timeout)
	c.RefreshTokenTTL = c.Duration(m, refresh_token_ttl)
	c.AccessRevocationCacheTTL = c.Duration(m, access_revocation_cache_ttl)
	c.OTPTTLSeconds = c.Int(m, otp_ttl_seconds)
	c.MailMode = c.String(m, mail_mode)
	c.SmtpHost = c.String(m, smtp_host)
	c.SmtpPort = c.Int(m, smtp_port)
	c.SmtpUser = c.String(m, smtp_user)
	c.SmtpFrom = c.String(m, smtp_from)
	c.CORSOrigin = c.String(m, cors_origin)
	c.GoogleClientID = c.String(m, google_client_id)
	c.AppleClientID = c.String(m, apple_client_id)
	c.AppleTeamID = c.String(m, apple_team_id)
	c.AppleKeyID = c.String(m, apple_key_id)
	c.AppleKeySecret = c.String(m, apple_key_secret)
	c.OAuthIssuer = c.String(m, oauth_issuer)
	c.OAuthJWKSURL = c.String(m, oauth_jwks_url)
	c.OAuthAudience = c.String(m, oauth_audience)
	c.OAuthResource = c.String(m, oauth_resource)
	c.OAuthResources = c.String(m, oauth_resources)
	c.OAuthScopesSupported = c.String(m, oauth_scopes_supported)
	c.OAuthASMode = c.String(m, oauth_as_mode)
	c.OAuthSigningKeySecret = c.String(m, oauth_signing_key_secret)
	c.OAuthAccessTokenTTL = c.Duration(m, oauth_access_token_ttl)
	c.OAuthRefreshTokenTTL = c.Duration(m, oauth_refresh_token_ttl)
	c.OAuthCodeTTL = c.Duration(m, oauth_code_ttl)
	c.OAuthMaxPendingClients = c.Int(m, oauth_max_pending_clients)
	c.OAuthMaxAuthRedirects = c.Int(m, oauth_max_auth_redirects)
	c.OAuthReplaceSameAppGrant = c.Bool(m, oauth_replace_same_app_grant)
	c.OAuthMaxGrantsPerUser = c.Int(m, oauth_max_grants_per_user)
	c.OAuthRedirectHosts = c.String(m, oauth_redirect_hosts)
	c.OAuthClientPurgeAge = c.Duration(m, oauth_client_purge_age)
	c.OutboundMaxRedirects = c.Int(m, outbound_max_redirects)
	c.OutboundMaxRPS = c.Float(m, outbound_max_rps)
	c.OutboundMaxPages = c.Int(m, outbound_max_pages)
	c.OutboundMaxItems = c.Int(m, outbound_max_items)
	c.TelephonyMaxBodyBytes = c.Int64(m, telephony_max_body_bytes)
	c.TelephonySignatureTolerance = c.Duration(m, telephony_signature_tolerance)
	c.OutboundMaxResponseSize = c.Int64(m, outbound_max_response_size)
	c.TrustedProxyCIDR = c.String(m, trusted_proxy_cidr)
	c.APIKeyMaxPerPartner = c.Int(m, api_key_max_per_partner)
	c.NotifyNewDeviceSignin = c.Bool(m, notify_new_device_signin)
	c.StepUpNewDevice = c.Bool(m, stepup_new_device)
	c.SecondFactorAllMethods = c.Bool(m, second_factor_all_methods)
	c.MaxSessionsPerUser = c.Int(m, max_sessions_per_user)
	c.RequestIDHeader = c.String(m, request_id_header)
	c.NatsURL = c.String(m, nats_url)
	c.NatsName = c.String(m, nats_name)
	c.NatsCredsSecret = c.String(m, nats_creds_secret)
	c.StorageMode = c.String(m, storage_mode)
	c.StorageBucket = c.String(m, storage_bucket)
	c.S3Endpoint = c.String(m, s3_endpoint)
	c.StorageCredentialSecret = c.String(m, storage_credential_secret)
	c.DmsMaxBytes = c.Int64(m, dms_max_bytes)
	c.ScanMode = c.String(m, scan_mode)
	c.ScanAddr = c.String(m, scan_addr)
	c.ExtractMode = c.String(m, extract_mode)
	c.ExtractMaxBytes = c.Int64(m, extract_max_bytes)
	c.ExtractOCRMaxPages = c.Int(m, extract_ocr_max_pages)
	c.StoragePublicBaseURL = c.String(m, storage_public_base_url)
	c.StorageAccountURL = c.String(m, storage_account_url)
	c.StorageRegion = c.String(m, storage_region)
	c.MessagingMode = c.String(m, messaging_mode)
	c.MaxRequestSize = c.Int64(m, max_request_size)
	c.HttpReadTimeout = c.Int(m, http_read_timeout)
	c.HttpWriteTimeout = c.Int(m, http_write_timeout)
	c.HttpMaxHeaderValues = c.Int(m, http_max_header_values)
	c.HttpIdleTimeout = c.Int(m, http_idle_timeout)
	c.HCPort = c.Int(m, hc_port)
	c.DebugPort = c.Int(m, debug_port)
	c.PushMode = c.String(m, push_mode)
	c.APNsKeyID = c.String(m, apns_key_id)
	c.APNsTeamID = c.String(m, apns_team_id)
	c.APNsBundleID = c.String(m, apns_bundle_id)
	c.APNsKeySecret = c.String(m, apns_key_secret)
	c.APNsSandbox = c.Bool(m, apns_sandbox)
	c.APNsTokenTTL = c.Duration(m, apns_token_ttl)
	c.RedisURL = c.String(m, redis_url)
	c.ValkeyURL = c.String(m, valkey_url)
	c.ValkeyCluster = c.Bool(m, valkey_cluster)
	c.SMSProvider = c.String(m, sms_provider)
	c.SMSServiceSID = c.String(m, sms_service_sid)
	c.PayoutProvider = c.String(m, payout_provider)
	c.PayoutReturnURL = c.String(m, payout_return_url)
	c.PayoutWebhookURL = c.String(m, payout_webhook_url)
	c.AirwallexAPIBase = c.String(m, airwallex_api_base)
	c.AirwallexXferMethod = c.String(m, airwallex_transfer_method)
	c.AirwallexXferReason = c.String(m, airwallex_transfer_reason)
	c.WiseAPIBase = c.String(m, wise_api_base)
	c.WiseProfileID = c.String(m, wise_profile_id)
	c.SqsAckDeadline = c.Duration(m, sqs_ack_deadline)
	c.SqsNackBackoffSeconds = c.Int(m, sqs_nack_backoff_seconds)
	c.NatsBackoff = c.Duration(m, nats_backoff)
	c.NatsConnectTimeout = c.Duration(m, nats_connect_timeout)
	c.NatsFetchTimeout = c.Duration(m, nats_fetch_timeout)
	c.NatsAckWait = c.Duration(m, nats_ack_wait)
	c.NatsMaxDeliver = c.Int(m, nats_max_deliver)
	c.NatsMaxAckPending = c.Int(m, nats_max_ack_pending)
	c.SmtpDialTimeout = c.Duration(m, smtp_dial_timeout)
	c.SmtpDeadline = c.Duration(m, smtp_deadline)
	c.QuotaCacheTTL = c.Duration(m, quota_cache_ttl)
	c.OAuthJWKSCacheTTL = c.Duration(m, oauth_jwks_cache_ttl)
	c.SocialJWKSCacheTTL = c.Duration(m, social_jwks_cache_ttl)
	c.OAuthStateTTLSeconds = c.Int(m, oauth_state_ttl_seconds)
	c.OAuthConnectLeaseSeconds = c.Int(m, oauth_connect_lease_seconds)
	c.OAuthAccessTokenCacheTTL = c.Duration(m, oauth_access_token_cache_ttl)
	c.OTPTokenTTL = c.Duration(m, otp_token_ttl)
	c.SocialNonceTTL = c.Duration(m, social_nonce_ttl)
	c.RegistrationConfirmationTTL = c.Duration(m, registration_confirmation_ttl)
	c.StaffInviteTTL = c.boundedDuration(m, staff_invite_ttl, 7*24*time.Hour, time.Second, 30*24*time.Hour)
	c.MaxRegistrationAttempts = c.Int(m, max_registration_attempts)
	c.Verify2FAWindow = c.Duration(m, verify_2fa_window)
	c.Verify2FAPerIP = c.Int(m, verify_2fa_per_ip)
	c.OTPSendWindow = c.Duration(m, otp_send_window)
	c.OTPSendPerContact = c.Int(m, otp_send_per_contact)
	c.OTPSendPerIP = c.Int(m, otp_send_per_ip)
	c.HumanVerifierMode = c.String(m, human_verifier_mode)
	c.HumanVerifierSecret = c.String(m, human_verifier_secret)
	c.StorageClockSkew = c.Duration(m, storage_clock_skew)
	c.HumanVerifierTimeout = c.Duration(m, human_verifier_timeout)
	c.HumanVerifierMinScore = c.Float(m, human_verifier_min_score)
	c.HumanVerifierAction = c.String(m, human_verifier_action)
	c.HumanVerifierHostnames = c.String(m, human_verifier_hostnames)
	c.MaxListPageSize = c.Int(m, max_list_page_size)
	c.DefaultListPageSize = c.Int(m, default_list_page_size)
	c.MaxExportRows = c.Int(m, max_export_rows)
	c.PostWriteTimeout = c.Duration(m, post_write_timeout)
	c.StripeWebhookTolerance = c.Duration(m, stripe_webhook_tolerance)
	c.StripeMaxRetries = c.Int(m, stripe_max_retries)
	c.WebhookClaimLeaseSeconds = c.Int(m, webhook_claim_lease_seconds)
	c.DefaultOutboundTimeout = c.Duration(m, default_outbound_timeout)
	c.SnowflakeStatePersistMs = c.Int64(m, snowflake_state_persist_ms)
	c.MemoryCacheSweepInterval = c.boundedDuration(m, memory_cache_sweep_interval, time.Minute, time.Second, 24*time.Hour)
	c.MemoryCacheMaxEntries = c.Int(m, memory_cache_max_entries)
	c.DefaultCommissionRateBP = c.Int(m, default_commission_rate_bp)
	c.CommissionHoldDays = c.Int(m, commission_hold_days)
	c.AgencyPayoutMinMinor = c.Int64(m, agency_payout_min_minor)
	c.DomainChallengeTTL = c.Duration(m, domain_challenge_ttl)
	c.DomainCodeTTL = c.Duration(m, domain_code_ttl)
	c.DomainChallengeAttempts = c.Int(m, domain_challenge_attempts)
	c.DomainChallengeCooldown = c.Duration(m, domain_challenge_cooldown)
	c.DomainRecheckInterval = c.Duration(m, domain_recheck_interval)
	c.DomainRecheckGrace = c.Duration(m, domain_recheck_grace)
	c.DomainIdentityMaxAge = c.Duration(m, domain_identity_max_age)
	c.DomainVerificationLabel = c.String(m, domain_verification_label)
	c.IdempotencyWindow = c.boundedDuration(m, idempotency_window, 24*time.Hour, time.Hour, 7*24*time.Hour)
	c.WebSocketTicketTTL = c.boundedDuration(m, websocket_ticket_ttl, 30*time.Second, 5*time.Second, 5*time.Minute)
	c.UploadReadTimeout = c.boundedDuration(m, upload_read_timeout, time.Minute, time.Second, time.Hour)
	c.SigninHandoffTTL = c.Duration(m, signin_handoff_ttl)
	c.SSOMaxDocumentSize = c.Int64(m, sso_max_document_size)
	c.SSOMetadataMaxStale = c.Duration(m, sso_metadata_max_stale)
	c.SSOConnectionCacheSize = c.Int(m, sso_connection_cache_size)
	c.SCIMMaxActiveTokens = c.Int(m, scim_max_active_tokens)
	c.SCIMTokenMaxDays = c.Int(m, scim_token_max_days)
	c.SCIMMaxGroupMembers = c.Int(m, scim_max_group_members)
	c.SCIMMaxPatchOperations = c.Int(m, scim_max_patch_operations)

	if c.RefreshTokenTTL <= 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be positive", refresh_token_ttl))
	}
	if c.AccessRevocationCacheTTL < 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot be negative", access_revocation_cache_ttl))
	}
	if c.OAuthClientPurgeAge == 0 {
		c.OAuthClientPurgeAge = 24 * time.Hour
	} else if c.OAuthClientPurgeAge < time.Minute {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be at least 60", oauth_client_purge_age))
	}
	if c.OAuthAccessTokenCacheTTL < 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot be negative", oauth_access_token_cache_ttl))
	}
	for flag, n := range map[string]int{oauth_max_pending_clients: c.OAuthMaxPendingClients, oauth_max_grants_per_user: c.OAuthMaxGrantsPerUser,
		api_key_max_per_partner: c.APIKeyMaxPerPartner, max_sessions_per_user: c.MaxSessionsPerUser, extract_ocr_max_pages: c.ExtractOCRMaxPages} {
		if n < 0 {
			c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot be negative", flag))
		}
	}
	for flag, n := range map[string]int64{outbound_max_response_size: c.OutboundMaxResponseSize, outbound_max_pages: int64(c.OutboundMaxPages),
		outbound_max_items: int64(c.OutboundMaxItems), telephony_max_body_bytes: c.TelephonyMaxBodyBytes, telephony_signature_tolerance: int64(c.TelephonySignatureTolerance)} {
		if n <= 0 {
			c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be positive", flag))
		}
	}
	if c.DefaultCommissionRateBP <= 0 || c.DefaultCommissionRateBP > 10000 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be between 1 and 10000", default_commission_rate_bp))
	}
	if c.CommissionHoldDays < 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot be negative", commission_hold_days))
	}
	if c.AgencyPayoutMinMinor < 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot be negative", agency_payout_min_minor))
	}
	if c.DebugPort < 0 || c.DebugPort > 65535 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be between 0 and 65535", debug_port))
	}
	if c.MaxExportRows == 0 {
		c.MaxExportRows = 10000
	} else if c.MaxExportRows < 0 || c.MaxExportRows > 1000000 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be between 1 and 1000000", max_export_rows))
	}
	if c.HttpMaxHeaderValues == 0 {
		c.HttpMaxHeaderValues = 500
	} else if c.HttpMaxHeaderValues < 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot be negative", http_max_header_values))
	}
	if c.OTPSendWindow <= 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be positive", otp_send_window))
	}
	if c.StorageClockSkew == 0 {
		c.StorageClockSkew = 300 * time.Second
	} else if c.StorageClockSkew < 0 || c.StorageClockSkew > time.Hour {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be between 0 and 3600 seconds", storage_clock_skew))
	}
	if c.HumanVerifierTimeout == 0 {
		c.HumanVerifierTimeout = 5 * time.Second
	} else if c.HumanVerifierTimeout < 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot be negative", human_verifier_timeout))
	}
	if c.HumanVerifierMinScore == 0 {
		c.HumanVerifierMinScore = 0.5
	} else if !(c.HumanVerifierMinScore > 0 && c.HumanVerifierMinScore <= 1) {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be within 0 and 1", human_verifier_min_score))
	}
	if c.OTPSendPerContact < 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot be negative", otp_send_per_contact))
	}
	if c.OTPSendPerIP < 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot be negative", otp_send_per_ip))
	}
	if c.MemoryCacheMaxEntries < 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot be negative", memory_cache_max_entries))
	}
	for flag, d := range map[string]time.Duration{domain_challenge_ttl: c.DomainChallengeTTL, domain_code_ttl: c.DomainCodeTTL, domain_recheck_interval: c.DomainRecheckInterval} {
		if d <= 0 {
			c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be positive", flag))
		}
	}
	if c.DomainIdentityMaxAge <= c.DomainRecheckInterval {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must exceed %s, or healthy evidence expires between re-checks", domain_identity_max_age, domain_recheck_interval))
	}
	if c.DomainChallengeAttempts <= 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be positive", domain_challenge_attempts))
	} else if c.DomainChallengeAttempts > maxDomainChallengeAttempts {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot exceed %d", domain_challenge_attempts, maxDomainChallengeAttempts))
	}
	if c.DomainChallengeCooldown < 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot be negative", domain_challenge_cooldown))
	}
	if c.DomainRecheckGrace < 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: cannot be negative", domain_recheck_grace))
	}
	if !domainLabel.MatchString(c.DomainVerificationLabel) {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: want 1-63 lowercase letters, digits or hyphens", domain_verification_label))
	}
	for flag, d := range map[string]time.Duration{signin_handoff_ttl: c.SigninHandoffTTL, sso_metadata_max_stale: c.SSOMetadataMaxStale} {
		if d <= 0 {
			c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be positive", flag))
		}
	}
	if c.SSOMaxDocumentSize <= 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be positive", sso_max_document_size))
	}
	for flag, n := range map[string]int{sso_connection_cache_size: c.SSOConnectionCacheSize, scim_max_active_tokens: c.SCIMMaxActiveTokens,
		scim_token_max_days: c.SCIMTokenMaxDays, scim_max_group_members: c.SCIMMaxGroupMembers, scim_max_patch_operations: c.SCIMMaxPatchOperations} {
		if n <= 0 {
			c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be positive", flag))
		}
	}
	if c.WebhookClaimLeaseSeconds <= 0 {
		c.parseErrs = append(c.parseErrs, fmt.Errorf("%s: must be positive — a zero lease makes every webhook claim instantly stealable", webhook_claim_lease_seconds))
	}
	return c.ParseErr()
}
