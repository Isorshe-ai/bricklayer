package main

import (
	"encoding/hex"
	"fmt"
	"net/mail"
	"strings"
)

func normalizeOrganisationEmail(value string) (string, error) {
	value = strings.TrimSpace(value)
	address, err := mail.ParseAddress(value)
	if err != nil || address.Address != value || len(value) > 254 {
		return "", fmt.Errorf("a valid email address is required")
	}
	return strings.ToLower(value), nil
}

func validOrganisationRole(role string) bool {
	switch role {
	case "owner", "administrator", "admin", "operator", "approver", "viewer":
		return true
	default:
		return false
	}
}

func validateInvitationPassword(password string) error {
	if len(password) < 16 || len(password) > 72 {
		return fmt.Errorf("password must be between 16 and 72 bytes")
	}
	return nil
}

func validOrganisationMemberID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	_, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	return err == nil
}
