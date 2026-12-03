package main

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const defaultAllowedOrigins = "http://localhost:5173,http://127.0.0.1:5173"

func configuredAllowedOrigins(value string) (map[string]struct{}, error) {
	if strings.TrimSpace(value) == "" {
		value = defaultAllowedOrigins
	}
	origins := make(map[string]struct{})
	for _, entry := range strings.Split(value, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		origin, err := normalizeOrigin(entry)
		if err != nil {
			return nil, fmt.Errorf("invalid CORS origin %q: %w", entry, err)
		}
		origins[origin] = struct{}{}
	}
	if len(origins) == 0 {
		return nil, fmt.Errorf("at least one allowed CORS origin is required")
	}
	return origins, nil
}

func normalizeOrigin(value string) (string, error) {
	parsed, err := url.Parse(value)
	if err != nil {
		return "", err
	}
	if (parsed.Scheme != "http" && parsed.Scheme != "https") ||
		parsed.Host == "" || parsed.User != nil || parsed.Path != "" ||
		parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return "", fmt.Errorf("expected an http(s) origin without path, credentials, query, or fragment")
	}
	return strings.ToLower(parsed.Scheme + "://" + parsed.Host), nil
}

func applyCORSHeaders(w http.ResponseWriter, r *http.Request, allowedOrigins map[string]struct{}) bool {
	originHeader := strings.TrimSpace(r.Header.Get("Origin"))
	if originHeader == "" {
		return true
	}
	origin, err := normalizeOrigin(originHeader)
	if err != nil {
		writeError(w, r, http.StatusForbidden, "ORIGIN_NOT_ALLOWED", "Request origin is not allowed.", nil)
		return false
	}
	if _, ok := allowedOrigins[origin]; !ok {
		writeError(w, r, http.StatusForbidden, "ORIGIN_NOT_ALLOWED", "Request origin is not allowed.", nil)
		return false
	}
	w.Header().Add("Vary", "Origin")
	w.Header().Set("Access-Control-Allow-Origin", originHeader)
	w.Header().Set("Access-Control-Allow-Credentials", "true")
	w.Header().Set("Access-Control-Allow-Headers", "Content-Type,Idempotency-Key,X-Request-ID,X-Agent-Credential,Authorization")
	w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PATCH,OPTIONS")
	return true
}
