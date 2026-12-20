package config

import (
	"strings"
	"testing"
	"time"
)

// Every flag KeelConfig.Apply reads. A flag added there but not here fails
// these tests with a missing-flag error.
var keelTestFlagIDs = []string{
	http_api_port, https_port, tls_cert, tls_key, max_tls_version, metrics_addr,
	session_timeout, refresh_token_ttl, access_revocation_cache_ttl, otp_ttl_seconds, mail_mode, smtp_host, smtp_port,
	smtp_user, smtp_from, cors_origin, google_client_id, apple_client_id,
	apple_team_id, apple_key_id, apple_key_secret,
	oauth_issuer, oauth_jwks_url, oauth_audience, oauth_resource,
	oauth_resources, oauth_scopes_supported, oauth_as_mode,
	oauth_signing_key_secret, oauth_access_token_ttl, oauth_refresh_token_ttl,
	oauth_code_ttl, oauth_max_pending_clients, oauth_max_auth_redirects, oauth_replace_same_app_grant, oauth_max_grants_per_user, oauth_redirect_hosts, oauth_client_purge_age,
	api_key_max_per_partner, notify_new_device_signin, stepup_new_device, second_factor_all_methods, max_sessions_per_user, outbound_max_redirects,
	outbound_max_rps, outbound_max_pages, outbound_max_items, telephony_max_body_bytes, telephony_signature_tolerance, outbound_max_response_size, trusted_proxy_cidr, request_id_header, nats_url, nats_name,
	nats_creds_secret, storage_mode, storage_bucket, s3_endpoint, storage_credential_secret, dms_max_bytes, scan_mode, scan_addr, extract_mode, extract_max_bytes, extract_ocr_max_pages,
	storage_public_base_url, storage_account_url, storage_region, storage_clock_skew, messaging_mode,
	max_request_size, http_read_timeout, http_write_timeout, http_max_header_values,
	http_idle_timeout, hc_port, debug_port, push_mode, apns_key_id, apns_team_id,
	apns_bundle_id, apns_key_secret, apns_sandbox, apns_token_ttl, redis_url, valkey_url,
	valkey_cluster, sms_provider, sms_service_sid, payout_provider,
	payout_return_url, payout_webhook_url, airwallex_api_base,
	airwallex_transfer_method, airwallex_transfer_reason, wise_api_base,
	wise_profile_id, sqs_ack_deadline, sqs_nack_backoff_seconds, nats_backoff,
	nats_connect_timeout, nats_fetch_timeout, nats_ack_wait, nats_max_deliver,
	nats_max_ack_pending, smtp_dial_timeout, smtp_deadline, quota_cache_ttl,
	oauth_jwks_cache_ttl, social_jwks_cache_ttl, oauth_state_ttl_seconds,
	oauth_connect_lease_seconds, oauth_access_token_cache_ttl, otp_token_ttl, social_nonce_ttl,
	registration_confirmation_ttl, staff_invite_ttl, max_registration_attempts,
	verify_2fa_window, verify_2fa_per_ip, otp_send_window, otp_send_per_contact, otp_send_per_ip,
	human_verifier_mode, human_verifier_secret, human_verifier_timeout,
	human_verifier_min_score, human_verifier_action, human_verifier_hostnames,
	max_list_page_size,
	default_list_page_size, max_export_rows, post_write_timeout, stripe_webhook_tolerance,
	stripe_max_retries, webhook_claim_lease_seconds,
	default_outbound_timeout, snowflake_state_persist_ms,
	memory_cache_sweep_interval, memory_cache_max_entries,
	default_commission_rate_bp,
	commission_hold_days, agency_payout_min_minor,
	domain_challenge_ttl, domain_code_ttl, domain_challenge_attempts, domain_challenge_cooldown,
	domain_recheck_interval, domain_recheck_grace, domain_identity_max_age, domain_verification_label,
	idempotency_window, websocket_ticket_ttl, upload_read_timeout, signin_handoff_ttl, sso_max_document_size, sso_metadata_max_stale, sso_connection_cache_size,
	scim_max_active_tokens, scim_token_max_days, scim_max_group_members, scim_max_patch_operations,
}

func keelRows() ConfigRows {
	m := make(ConfigRows, len(keelTestFlagIDs))
	for _, id := range keelTestFlagIDs {
		m[id] = ConfigRow{}
	}
	m[default_commission_rate_bp] = ConfigRow{Default: "2000"}
	m[refresh_token_ttl] = ConfigRow{Default: "2592000"}
	m[outbound_max_response_size] = ConfigRow{Default: "16777216"}
	m[outbound_max_pages] = ConfigRow{Default: "50"}
	m[outbound_max_items] = ConfigRow{Default: "50000"}
	m[telephony_max_body_bytes] = ConfigRow{Default: "65536"}
	m[telephony_signature_tolerance] = ConfigRow{Default: "300"}
	m[commission_hold_days] = ConfigRow{Default: "14"}
	m[agency_payout_min_minor] = ConfigRow{Default: "2500"}
	m[webhook_claim_lease_seconds] = ConfigRow{Default: "900"}
	m[otp_send_window] = ConfigRow{Default: "600"}
	m[otp_send_per_contact] = ConfigRow{Default: "3"}
	m[otp_send_per_ip] = ConfigRow{Default: "10"}
	m[domain_challenge_ttl] = ConfigRow{Default: "86400"}
	m[signin_handoff_ttl] = ConfigRow{Default: "300"}
	m[sso_max_document_size] = ConfigRow{Default: "1048576"}
	m[sso_metadata_max_stale] = ConfigRow{Default: "86400"}
	m[sso_connection_cache_size] = ConfigRow{Default: "1024"}
	m[scim_max_active_tokens] = ConfigRow{Default: "5"}
	m[scim_token_max_days] = ConfigRow{Default: "3650"}
	m[scim_max_group_members] = ConfigRow{Default: "10000"}
	m[scim_max_patch_operations] = ConfigRow{Default: "1000"}
	m[domain_code_ttl] = ConfigRow{Default: "900"}
	m[domain_challenge_attempts] = ConfigRow{Default: "5"}
	m[domain_challenge_cooldown] = ConfigRow{Default: "60"}
	m[domain_recheck_interval] = ConfigRow{Default: "86400"}
	m[domain_recheck_grace] = ConfigRow{Default: "259200"}
	m[domain_identity_max_age] = ConfigRow{Default: "604800"}
	m[domain_verification_label] = ConfigRow{Default: "domain-verification"}
	return m
}

func applyKeelForTest(c *KeelConfig, rows ConfigRows) error {
	return c.Apply(rows)
}

func TestApplyKeel_MalformedValuesFailLoudly(t *testing.T) {
	m := keelRows()
	m[http_api_port] = ConfigRow{Value: "eight-thousand"}
	m[valkey_cluster] = ConfigRow{Value: "flase"}
	m[outbound_max_rps] = ConfigRow{Value: "1,5"}
	m[smtp_deadline] = ConfigRow{Value: "30s"}

	err := applyKeelForTest(&KeelConfig{}, m)
	if err == nil {
		t.Fatal("ApplyKeel: want error for malformed values, got nil")
	}
	for _, want := range []string{
		"http_api_port", "eight-thousand",
		"valkey_cluster", "flase",
		"outbound_max_rps", "1,5",
		"smtp_deadline", "30s",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error should mention %q; got: %v", want, err)
		}
	}
}

func TestApplyKeel_ExplicitZeroAndEmptyAreValid(t *testing.T) {
	m := keelRows()
	m[hc_port] = ConfigRow{Value: "0"}
	m[session_timeout] = ConfigRow{Default: "300"}

	c := &KeelConfig{}
	if err := applyKeelForTest(c, m); err != nil {
		t.Fatalf("ApplyKeel: %v", err)
	}
	if c.HCPort != 0 {
		t.Errorf("HCPort = %d, want 0", c.HCPort)
	}
	if c.SessionTimeout != 300 {
		t.Errorf("SessionTimeout = %d, want 300 (from default)", c.SessionTimeout)
	}
	if c.SmtpDeadline != 0 {
		t.Errorf("SmtpDeadline = %v, want 0 for empty value", c.SmtpDeadline)
	}
}

func TestApplyKeel_MissingFlagRows(t *testing.T) {
	m := keelRows()
	delete(m, mail_mode)
	err := applyKeelForTest(&KeelConfig{}, m)
	if err == nil || !strings.Contains(err.Error(), "mail_mode") {
		t.Fatalf("want missing-flag error naming mail_mode, got: %v", err)
	}
}

func TestApplyKeel_InvalidAgencyValuesFailLoudly(t *testing.T) {
	m := keelRows()
	m[default_commission_rate_bp] = ConfigRow{Value: "10001"}
	m[commission_hold_days] = ConfigRow{Value: "-1"}
	m[agency_payout_min_minor] = ConfigRow{Value: "-1"}
	err := applyKeelForTest(&KeelConfig{}, m)
	if err == nil {
		t.Fatal("ApplyKeel: want invalid agency flag error")
	}
	for _, flag := range []string{default_commission_rate_bp, commission_hold_days, agency_payout_min_minor} {
		if !strings.Contains(err.Error(), flag) {
			t.Errorf("error should mention %q; got %v", flag, err)
		}
	}
}

func TestApplyKeel_RejectsNegativeMemoryCacheCapacity(t *testing.T) {
	m := keelRows()
	m[memory_cache_max_entries] = ConfigRow{Value: "-1"}
	err := applyKeelForTest(&KeelConfig{}, m)
	if err == nil || !strings.Contains(err.Error(), memory_cache_max_entries) {
		t.Fatalf("want %s validation error, got %v", memory_cache_max_entries, err)
	}
}

func TestApplyKeel_RefreshTokenTTLIsPositive(t *testing.T) {
	m := keelRows()
	m[refresh_token_ttl] = ConfigRow{Value: "0"}
	err := applyKeelForTest(&KeelConfig{}, m)
	if err == nil || !strings.Contains(err.Error(), refresh_token_ttl) {
		t.Fatalf("want %s validation error, got %v", refresh_token_ttl, err)
	}
}

func TestApplyKeel_RejectsNegativeOAuthPendingClientLimit(t *testing.T) {
	m := keelRows()
	m[oauth_max_pending_clients] = ConfigRow{Value: "-1"}
	err := applyKeelForTest(&KeelConfig{}, m)
	if err == nil || !strings.Contains(err.Error(), oauth_max_pending_clients) {
		t.Fatalf("want %s validation error, got %v", oauth_max_pending_clients, err)
	}
}

func TestApplyKeel_DomainChallengeAttemptsFitsStorage(t *testing.T) {
	m := keelRows()
	m[domain_challenge_attempts] = ConfigRow{Value: "32767"}
	err := applyKeelForTest(&KeelConfig{}, m)
	if err == nil || !strings.Contains(err.Error(), domain_challenge_attempts) {
		t.Fatalf("want %s validation error, got %v", domain_challenge_attempts, err)
	}
}

func TestParseErr_DownstreamAccumulateAndClear(t *testing.T) {
	c := &AbstractConfig{}
	rows := ConfigRows{"window": {Value: "60"}, "count": {Value: "abc"}}
	if got := c.Duration(rows, "window"); got != 60*time.Second {
		t.Errorf("Duration = %v, want 60s", got)
	}
	_ = c.Int(rows, "count")
	_ = c.String(rows, "absent")
	err := c.ParseErr()
	if err == nil || !strings.Contains(err.Error(), "abc") || !strings.Contains(err.Error(), "count") {
		t.Fatalf("want parse error naming flag count and value abc, got: %v", err)
	}
	if !strings.Contains(err.Error(), "absent") {
		t.Errorf("error should report the missing flag absent; got: %v", err)
	}
	if err := c.ParseErr(); err != nil {
		t.Fatalf("ParseErr should clear after reporting, got: %v", err)
	}
}

func TestApplyRejectsNonPositiveLimits(t *testing.T) {
	for _, flag := range []string{outbound_max_response_size, outbound_max_pages, outbound_max_items, telephony_max_body_bytes, telephony_signature_tolerance} {
		for _, value := range []string{"0", "-1"} {
			rows := keelRows()
			row := rows[flag]
			row.Value = value
			rows[flag] = row
			if err := (&KeelConfig{}).Apply(rows); err == nil || !strings.Contains(err.Error(), flag) {
				t.Fatalf("%s=%s: err = %v", flag, value, err)
			}
		}
	}
}

func TestApplyKeel_AirwallexTransferFlags(t *testing.T) {
	m := keelRows()
	m[airwallex_transfer_method] = ConfigRow{Value: "SWIFT", Default: "LOCAL"}
	m[airwallex_transfer_reason] = ConfigRow{Default: "professional_business_services"}

	c := &KeelConfig{}
	if err := applyKeelForTest(c, m); err != nil {
		t.Fatalf("ApplyKeel: %v", err)
	}
	if c.AirwallexXferMethod != "SWIFT" {
		t.Errorf("AirwallexXferMethod = %q, want SWIFT", c.AirwallexXferMethod)
	}
	if c.AirwallexXferReason != "professional_business_services" {
		t.Errorf("AirwallexXferReason = %q, want default", c.AirwallexXferReason)
	}
}

func TestApplyKeel_OTPSendCapZeroDisablesNegativeFails(t *testing.T) {
	m := keelRows()
	m[otp_send_per_contact] = ConfigRow{Value: "0"}
	m[otp_send_per_ip] = ConfigRow{Value: "0"}
	if err := (&KeelConfig{}).Apply(m); err != nil {
		t.Fatalf("zero caps: %v", err)
	}
	m[otp_send_per_ip] = ConfigRow{Value: "-1"}
	if err := (&KeelConfig{}).Apply(m); err == nil || !strings.Contains(err.Error(), otp_send_per_ip) {
		t.Fatalf("negative cap: err = %v", err)
	}
}

func TestApplyKeel_HumanVerifierTimeout(t *testing.T) {
	m := keelRows()
	c := &KeelConfig{}
	if err := c.Apply(m); err != nil || c.HumanVerifierTimeout != 5*time.Second {
		t.Fatalf("zero timeout: %v, got %v", err, c.HumanVerifierTimeout)
	}
	m[human_verifier_timeout] = ConfigRow{Value: "-1"}
	if err := (&KeelConfig{}).Apply(m); err == nil || !strings.Contains(err.Error(), human_verifier_timeout) {
		t.Fatalf("negative timeout: err = %v", err)
	}
}

func TestApplyKeel_HumanVerifierMinScore(t *testing.T) {
	m := keelRows()
	c := &KeelConfig{}
	if err := c.Apply(m); err != nil || c.HumanVerifierMinScore != 0.5 {
		t.Fatalf("zero score: %v, got %v", err, c.HumanVerifierMinScore)
	}
	for _, value := range []string{"-0.1", "1.5", "NaN", "+Inf"} {
		m[human_verifier_min_score] = ConfigRow{Value: value}
		if err := (&KeelConfig{}).Apply(m); err == nil || !strings.Contains(err.Error(), human_verifier_min_score) {
			t.Fatalf("%s: err = %v", value, err)
		}
	}
}

func TestApplyKeel_OAuthClientPurgeAge(t *testing.T) {
	for value, want := range map[string]time.Duration{"0": 24 * time.Hour, "60": time.Minute} {
		m := keelRows()
		m[oauth_client_purge_age] = ConfigRow{Value: value}
		c := &KeelConfig{}
		if err := applyKeelForTest(c, m); err != nil || c.OAuthClientPurgeAge != want {
			t.Errorf("%s: %s, %v", value, c.OAuthClientPurgeAge, err)
		}
	}
	m := keelRows()
	m[oauth_client_purge_age] = ConfigRow{Value: "59"}
	if err := applyKeelForTest(&KeelConfig{}, m); err == nil || !strings.Contains(err.Error(), oauth_client_purge_age) {
		t.Fatalf("want %s validation error, got %v", oauth_client_purge_age, err)
	}
}

func TestApplyKeel_MaxExportRows(t *testing.T) {
	c := &KeelConfig{}
	if err := c.Apply(keelRows()); err != nil || c.MaxExportRows != 10000 {
		t.Fatalf("zero: %v, got %d", err, c.MaxExportRows)
	}
	for _, value := range []string{"-1", "1000001"} {
		m := keelRows()
		m[max_export_rows] = ConfigRow{Value: value}
		if err := (&KeelConfig{}).Apply(m); err == nil || !strings.Contains(err.Error(), max_export_rows) {
			t.Fatalf("%s: err = %v", value, err)
		}
	}
}

func TestBoundedDurations(t *testing.T) {
	for id, bad := range map[string][]string{
		idempotency_window:          {"3599", "604801"},
		websocket_ticket_ttl:        {"4", "301", "-1"},
		upload_read_timeout:         {"3601", "-1"},
		staff_invite_ttl:            {"2592001", "-1"},
		memory_cache_sweep_interval: {"86401", "-1"},
	} {
		for _, v := range bad {
			m := keelRows()
			m[id] = ConfigRow{Default: v}
			if err := (&KeelConfig{}).Apply(m); err == nil || !strings.Contains(err.Error(), id) {
				t.Errorf("%s=%s: %v", id, v, err)
			}
		}
	}
	c := &KeelConfig{}
	if err := c.Apply(keelRows()); err != nil || c.IdempotencyWindow != 24*time.Hour || c.WebSocketTicketTTL != 30*time.Second || c.StaffInviteTTL != 7*24*time.Hour || c.MemoryCacheSweepInterval != time.Minute {
		t.Fatalf("zero must take the default: %v %v %v %v %v", err, c.IdempotencyWindow, c.WebSocketTicketTTL, c.StaffInviteTTL, c.MemoryCacheSweepInterval)
	}
}
