package main

import "testing"

func TestValidateBaselinePayload(t *testing.T) {
	payload := baselinePayload{
		Name:         " SSH baseline ",
		State:        map[string]string{"PasswordAuthentication": "no", "PermitRootLogin": "no"},
		ResourceType: "",
	}
	if err := validateBaselinePayload(&payload); err != nil {
		t.Fatalf("valid baseline was rejected: %v", err)
	}
	if payload.Name != "SSH baseline" || payload.ResourceType != "linux_server" {
		t.Fatalf("baseline defaults were not normalized: %#v", payload)
	}

	for _, invalid := range []baselinePayload{
		{Name: "empty state"},
		{Name: "invalid key", State: map[string]string{"bad key": "no"}},
		{Name: "unsupported type", ResourceType: "windows_server", State: map[string]string{"setting": "value"}},
		{Name: "oversized value", State: map[string]string{"setting": string(make([]byte, 257))}},
		{Name: "invalid environment", EnvironmentID: "not-a-uuid", State: map[string]string{"setting": "value"}},
	} {
		if err := validateBaselinePayload(&invalid); err == nil {
			t.Errorf("expected baseline %#v to be rejected", invalid)
		}
	}
}

func TestParsePolicyRuleUsesStoredDefinition(t *testing.T) {
	rule, err := parsePolicyRule(
		"policy-id", "version-id", "Test policy", "Description", "security", "high", "Fix it",
		[]byte(`{"observation_key":"PasswordAuthentication","operator":"equals","expected":"no","resource_types":["linux_server"]}`),
	)
	if err != nil {
		t.Fatalf("valid stored rule was rejected: %v", err)
	}
	if rule.ObservationKey != "PasswordAuthentication" || rule.Expected != "no" ||
		rule.VersionID != "version-id" || rule.DeduplicationKey != "policy:policy-id:PasswordAuthentication" {
		t.Fatalf("stored policy definition was not loaded correctly: %#v", rule)
	}
}

func TestParsePolicyRuleRejectsUnsupportedDefinitions(t *testing.T) {
	for _, definition := range []string{
		`{"observation_key":"PasswordAuthentication","operator":"contains","expected":"no"}`,
		`{"observation_key":"bad key","operator":"equals","expected":"no"}`,
		`{"observation_key":"PasswordAuthentication","operator":"equals","expected":{"nested":true}}`,
		`{"observation_key":"PasswordAuthentication","operator":"equals","expected":"no","resource_types":["windows_server"]}`,
	} {
		if _, err := parsePolicyRule("p", "v", "policy", "", "security", "high", "", []byte(definition)); err == nil {
			t.Errorf("expected unsupported definition to be rejected: %s", definition)
		}
	}
}
