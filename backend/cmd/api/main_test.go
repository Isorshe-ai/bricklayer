package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func TestFmtString(t *testing.T) {
	if fmtString("no") != "no" {
		t.Fatal("expected no")
	}
	if fmtString(map[string]string{"value": "yes"}) == "" {
		t.Fatal("expected serialized value")
	}
}

func TestHealthEndpointCannotBeConstructed(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health/live", nil)
	if req.Method != "GET" {
		t.Fatal("unexpected method")
	}
	if !strings.Contains(req.URL.Path, "health") {
		t.Fatal("unexpected path")
	}
}

func TestSessionTokenHashIsStable(t *testing.T) {
	token := "test-session-token"
	if sessionTokenHash(token) != sessionTokenHash(token) {
		t.Fatal("session token hash should be deterministic")
	}
	if sessionTokenHash(token) == token {
		t.Fatal("session token must be hashed")
	}
}

func TestBootstrapPasswordValidationSupportsExistingLegacyAccounts(t *testing.T) {
	legacyPassword := "legacy-pass"
	hash, err := bcrypt.GenerateFromPassword([]byte(legacyPassword), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateBootstrapPassword(legacyPassword, string(hash), true); err != nil {
		t.Fatalf("matching legacy password should remain usable: %v", err)
	}
	if err := validateBootstrapPassword("different-password", string(hash), true); err == nil {
		t.Fatal("mismatched existing-account password should be rejected")
	}
	if err := validateBootstrapPassword("short-password", "", false); err == nil {
		t.Fatal("new bootstrap accounts must reject short passwords")
	}
	if err := validateBootstrapPassword("a-new-bootstrap-password", "", false); err != nil {
		t.Fatalf("strong new bootstrap password should be accepted: %v", err)
	}
}

func TestNativeRemediationPlanValidation(t *testing.T) {
	plan := Plan{
		FindingID:       "finding",
		ResourceID:      "resource",
		Adapter:         "native",
		ActionType:      "ssh.disable_password_authentication",
		Parameters:      map[string]interface{}{"target": "/etc/ssh/sshd_config", "setting": "PasswordAuthentication", "value": "no"},
		ExpectedOutcome: map[string]interface{}{"setting": "PasswordAuthentication", "value": "no"},
		Version:         1,
	}
	if err := validateRemediationPlan(plan); err != nil {
		t.Fatalf("native plan should validate: %v", err)
	}
	plan.Parameters["value"] = "yes"
	if err := validateRemediationPlan(plan); err == nil {
		t.Fatal("unsafe native plan should be rejected")
	}
}

func TestAgentTaskVerificationRequiresSuccessfulReportedHostState(t *testing.T) {
	expected := map[string]interface{}{"setting": "PasswordAuthentication", "value": "no"}
	result := AgentTaskResult{Status: "succeeded", ObservedState: map[string]string{"PasswordAuthentication": "no"}}
	if !isAgentTaskVerified("ssh.disable_password_authentication", expected, result) {
		t.Fatal("successful task with the expected host state should verify")
	}
	result.ObservedState["PasswordAuthentication"] = "yes"
	if isAgentTaskVerified("ssh.disable_password_authentication", expected, result) {
		t.Fatal("a mismatched host state must not verify")
	}
	result.Status = "failed"
	result.ObservedState["PasswordAuthentication"] = "no"
	if isAgentTaskVerified("ssh.disable_password_authentication", expected, result) {
		t.Fatal("a failed action must not verify even if the reported state matches")
	}
	result.Status = "succeeded"
	if isAgentTaskVerified("arbitrary.command", expected, result) {
		t.Fatal("unknown actions must not verify")
	}
}

func TestCORSAllowsOnlyConfiguredOrigins(t *testing.T) {
	allowed := map[string]struct{}{"https://console.example.com": {}}
	request := httptest.NewRequest(http.MethodOptions, "/api/v1/resources", nil)
	request.Header.Set("Origin", "https://console.example.com")
	response := httptest.NewRecorder()
	if !applyCORSHeaders(response, request, allowed) {
		t.Fatal("configured origin should be allowed")
	}
	if response.Header().Get("Access-Control-Allow-Origin") != "https://console.example.com" ||
		response.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatal("expected credentials to be limited to the configured origin")
	}

	request = httptest.NewRequest(http.MethodGet, "/api/v1/resources", nil)
	request.Header.Set("Origin", "https://attacker.example")
	response = httptest.NewRecorder()
	if applyCORSHeaders(response, request, allowed) {
		t.Fatal("unconfigured origin should be rejected")
	}
	if response.Code != http.StatusForbidden || response.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("rejected origins must not receive CORS permission")
	}
}

func TestConfiguredCORSOriginsRejectPathsAndWildcards(t *testing.T) {
	for _, origin := range []string{"*", "https://example.com/app", "ftp://example.com"} {
		if _, err := configuredAllowedOrigins(origin); err == nil {
			t.Errorf("expected invalid origin %q to be rejected", origin)
		}
	}
}

func TestValidEnvironmentSlug(t *testing.T) {
	for _, slug := range []string{"production", "staging-west-2", "dev01"} {
		if !validEnvironmentSlug(slug) {
			t.Errorf("expected %q to be a valid environment slug", slug)
		}
	}
	for _, slug := range []string{"", "-staging", "staging-", "staging--west", "Staging", "staging_west"} {
		if validEnvironmentSlug(slug) {
			t.Errorf("expected %q to be rejected as an environment slug", slug)
		}
	}
}
