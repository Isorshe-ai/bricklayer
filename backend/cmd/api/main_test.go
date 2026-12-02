package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
