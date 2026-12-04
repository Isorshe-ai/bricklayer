package main

import "testing"

func TestNormalizeOrganisationEmail(t *testing.T) {
	email, err := normalizeOrganisationEmail("  USER@example.com ")
	if err != nil {
		t.Fatal(err)
	}
	if email != "user@example.com" {
		t.Fatalf("email was not normalised: %q", email)
	}
	for _, invalid := range []string{"", "not-an-email", "Name <user@example.com>", "user@example.com extra"} {
		if _, err := normalizeOrganisationEmail(invalid); err == nil {
			t.Errorf("expected invalid email %q to be rejected", invalid)
		}
	}
}

func TestValidOrganisationRole(t *testing.T) {
	for _, role := range []string{"owner", "administrator", "admin", "operator", "approver", "viewer"} {
		if !validOrganisationRole(role) {
			t.Errorf("expected role %q to be valid", role)
		}
	}
	for _, role := range []string{"", "user", "superuser"} {
		if validOrganisationRole(role) {
			t.Errorf("expected role %q to be rejected", role)
		}
	}
}

func TestInvitationPasswordValidation(t *testing.T) {
	for _, password := range []string{"short", string(make([]byte, 73))} {
		if err := validateInvitationPassword(password); err == nil {
			t.Errorf("expected password with %d bytes to be rejected", len(password))
		}
	}

	if err := validateInvitationPassword("a-secure-phrase-with-16"); err != nil {
		t.Fatalf("valid invitation password rejected: %v", err)
	}
}

func TestValidOrganisationMemberID(t *testing.T) {
	if !validOrganisationMemberID("123e4567-e89b-12d3-a456-426614174000") {
		t.Fatal("expected a UUID-formatted member ID to be accepted")
	}
	for _, value := range []string{"", "not-a-uuid", "123e4567_e89b-12d3-a456-426614174000"} {
		if validOrganisationMemberID(value) {
			t.Errorf("expected member ID %q to be rejected", value)
		}
	}
}
