package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/ssh"
)

func TestSSHDiscoveryEndpointPersistsVerifiedInventory(t *testing.T) {
	databaseURL := os.Getenv("BRICKLAYER_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set BRICKLAYER_TEST_DATABASE_URL to run the PostgreSQL discovery integration test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	userID := id("test-user")
	email := userID + "@integration.invalid"
	sessionToken := id("test-session")
	organisationID := "00000000-0000-0000-0000-000000000001"
	environmentID := "00000000-0000-0000-0000-000000000002"
	_, err = pool.Exec(ctx,
		`INSERT INTO users (id,email,password_hash,display_name) VALUES ($1,$2,'test-only','SSH integration test')`,
		userID, email)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, userID)
	_, err = pool.Exec(ctx,
		`INSERT INTO organisation_memberships (organisation_id,user_id,role) VALUES ($1,$2,'owner')`,
		organisationID, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx,
		`INSERT INTO sessions (user_id,organisation_id,token_hash,expires_at) VALUES ($1,$2,$3,NOW()+INTERVAL '1 hour')`,
		userID, organisationID, sessionTokenHash(sessionToken))
	if err != nil {
		t.Fatal(err)
	}

	machineID := id("machine")
	outputs := map[string]string{
		"hostname":                  "ssh-integration-host\n",
		"uname -s":                  "Linux\n",
		"uname -r":                  "6.8.0-integration\n",
		"uname -m":                  "x86_64\n",
		"cat /etc/machine-id":       machineID + "\n",
		"cat /etc/os-release":       "NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n",
		"getconf _NPROCESSORS_ONLN": "2\n",
		"awk '/^MemTotal:/ {print $2}' /proc/meminfo": "4096\n",
		"sshd -T": "passwordauthentication yes\npermitrootlogin no\n",
	}
	address, port, knownHostKey, _ := startSSHDiscoveryTestServer(t, outputs)
	store := &Store{db: pool}
	body, err := json.Marshal(sshDiscoveryPayload{
		Name: "integration-host", EnvironmentID: environmentID, Hostname: "ssh-integration-host",
		Address: address, Port: port, Username: "discovery", Password: "fixture-password",
		KnownHostKey: knownHostKey,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/discovery/ssh", strings.NewReader(string(body)))
	request.AddCookie(&http.Cookie{Name: "bricklayer_session", Value: sessionToken})
	response := httptest.NewRecorder()
	store.handleSSHDiscovery(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("expected discovery success, got %d: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "fixture-password") {
		t.Fatal("the discovery response must not expose submitted credentials")
	}

	var envelope struct {
		Data struct {
			ID         string `json:"id"`
			ResourceID string `json:"resource_id"`
			TargetID   string `json:"target_id"`
			Status     string `json:"status"`
		} `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Data.ID == "" || envelope.Data.ResourceID == "" || envelope.Data.TargetID == "" || envelope.Data.Status != "completed" {
		t.Fatalf("discovery response omitted persisted workflow identifiers: %#v", envelope.Data)
	}
	defer pool.Exec(ctx, `DELETE FROM discovery_jobs WHERE id=$1`, envelope.Data.ID)
	defer pool.Exec(ctx, `DELETE FROM ssh_targets WHERE id=$1`, envelope.Data.TargetID)
	defer pool.Exec(ctx, `DELETE FROM resources WHERE id=$1`, envelope.Data.ResourceID)

	var resourceMachineID, resourceMethod, resourceStatus string
	if err := pool.QueryRow(ctx,
		`SELECT machine_id,discovery_method,status FROM resources WHERE id=$1`,
		envelope.Data.ResourceID).Scan(&resourceMachineID, &resourceMethod, &resourceStatus); err != nil {
		t.Fatal(err)
	}
	if resourceMachineID != machineID || resourceMethod != "ssh" || resourceStatus != "healthy" {
		t.Fatalf("unexpected reconciled resource: machine_id=%q method=%q status=%q", resourceMachineID, resourceMethod, resourceStatus)
	}
	var passwordObservation, jobStatus, targetJSON, resultJSON string
	err = pool.QueryRow(ctx,
		`SELECT o.value #>> '{}',d.status,d.target::text,d.result::text
		 FROM discovery_jobs d
		 JOIN observations o ON o.resource_id=d.resource_id AND o.observation_key='PasswordAuthentication'
		 WHERE d.id=$1`,
		envelope.Data.ID).Scan(&passwordObservation, &jobStatus, &targetJSON, &resultJSON)
	if err != nil {
		t.Fatal(err)
	}
	if passwordObservation != "yes" || jobStatus != "completed" {
		t.Fatalf("SSH policy observation or job status was not persisted: observation=%q status=%q", passwordObservation, jobStatus)
	}
	var credentialReference *string
	if err := pool.QueryRow(ctx,
		`SELECT credential_reference FROM ssh_targets WHERE id=$1`,
		envelope.Data.TargetID).Scan(&credentialReference); err != nil {
		t.Fatal(err)
	}
	if credentialReference != nil || strings.Contains(targetJSON+resultJSON, "fixture-password") {
		t.Fatal("SSH credentials must not be stored in target or job data")
	}

	_, err = pool.Exec(ctx,
		`UPDATE resources SET discovery_method='agent',
		 metadata='{"discovery_source":"agent","agent_id":"integration-agent"}'::jsonb
		 WHERE id=$1`,
		envelope.Data.ResourceID)
	if err != nil {
		t.Fatal(err)
	}
	reconciliationRequest := httptest.NewRequest(http.MethodPost, "/api/v1/discovery/ssh", strings.NewReader(string(body)))
	reconciliationRequest.AddCookie(&http.Cookie{Name: "bricklayer_session", Value: sessionToken})
	reconciliationResponse := httptest.NewRecorder()
	store.handleSSHDiscovery(reconciliationResponse, reconciliationRequest)
	if reconciliationResponse.Code != http.StatusOK {
		t.Fatalf("expected SSH reconciliation success, got %d: %s", reconciliationResponse.Code, reconciliationResponse.Body.String())
	}
	var reconciliation struct {
		Data struct {
			ID         string `json:"id"`
			ResourceID string `json:"resource_id"`
			TargetID   string `json:"target_id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(reconciliationResponse.Body.Bytes(), &reconciliation); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM discovery_jobs WHERE id=$1`, reconciliation.Data.ID)
	defer pool.Exec(ctx, `DELETE FROM ssh_targets WHERE id=$1`, reconciliation.Data.TargetID)
	if reconciliation.Data.ID == "" || reconciliation.Data.ResourceID != envelope.Data.ResourceID || reconciliation.Data.TargetID == "" {
		t.Fatalf("SSH discovery did not reconcile the existing resource: %#v", reconciliation.Data)
	}
	var preservedMethod string
	var preservedMetadata map[string]string
	if err := pool.QueryRow(ctx,
		`SELECT discovery_method,metadata FROM resources WHERE id=$1`,
		envelope.Data.ResourceID).Scan(&preservedMethod, &preservedMetadata); err != nil {
		t.Fatal(err)
	}
	if preservedMethod != "agent" || preservedMetadata["discovery_source"] != "agent" ||
		preservedMetadata["agent_id"] != "integration-agent" ||
		preservedMetadata["ssh_target_id"] != reconciliation.Data.TargetID {
		t.Fatalf("SSH reconciliation overwrote existing resource metadata: method=%q metadata=%#v", preservedMethod, preservedMetadata)
	}
}

func TestSSHDiscoveryEndpointRecordsHostKeyFailure(t *testing.T) {
	databaseURL := os.Getenv("BRICKLAYER_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set BRICKLAYER_TEST_DATABASE_URL to run the PostgreSQL discovery integration test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	userID := id("test-user")
	email := userID + "@integration.invalid"
	sessionToken := id("test-session")
	organisationID := "00000000-0000-0000-0000-000000000001"
	environmentID := "00000000-0000-0000-0000-000000000002"
	_, err = pool.Exec(ctx,
		`INSERT INTO users (id,email,password_hash) VALUES ($1,$2,'test-only')`,
		userID, email)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, userID)
	_, err = pool.Exec(ctx,
		`INSERT INTO organisation_memberships (organisation_id,user_id,role) VALUES ($1,$2,'owner')`,
		organisationID, userID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = pool.Exec(ctx,
		`INSERT INTO sessions (user_id,organisation_id,token_hash,expires_at) VALUES ($1,$2,$3,NOW()+INTERVAL '1 hour')`,
		userID, organisationID, sessionTokenHash(sessionToken))
	if err != nil {
		t.Fatal(err)
	}

	address, port, _, _ := startSSHDiscoveryTestServer(t, map[string]string{"hostname": "must-not-be-trusted\n"})
	wrongKey, err := newSSHTestSigner()
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(sshDiscoveryPayload{
		Name: "untrusted-host", EnvironmentID: environmentID, Hostname: "untrusted-host",
		Address: address, Port: port, Username: "discovery", Password: "fixture-password",
		KnownHostKey: string(ssh.MarshalAuthorizedKey(wrongKey.PublicKey())),
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/api/v1/discovery/ssh", strings.NewReader(string(body)))
	request.AddCookie(&http.Cookie{Name: "bricklayer_session", Value: sessionToken})
	response := httptest.NewRecorder()
	(&Store{db: pool}).handleSSHDiscovery(response, request)
	if response.Code != http.StatusBadGateway {
		t.Fatalf("expected host-key mismatch to fail with 502, got %d: %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), "fixture-password") {
		t.Fatal("the discovery error must not expose submitted credentials")
	}
	var failedEnvelope struct {
		Error struct {
			Details struct {
				JobID string `json:"job_id"`
			} `json:"details"`
		} `json:"error"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &failedEnvelope); err != nil {
		t.Fatal(err)
	}
	if failedEnvelope.Error.Details.JobID == "" {
		t.Fatal("failed response must include the recorded job identifier")
	}
	defer pool.Exec(ctx, `DELETE FROM discovery_jobs WHERE id=$1`, failedEnvelope.Error.Details.JobID)
	var targetID string
	if err := pool.QueryRow(ctx,
		`SELECT target->>'target_id' FROM discovery_jobs WHERE id=$1`,
		failedEnvelope.Error.Details.JobID).Scan(&targetID); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM ssh_targets WHERE id=$1`, targetID)
	var failedStatus string
	if err := pool.QueryRow(ctx,
		`SELECT status FROM discovery_jobs WHERE id=$1`,
		failedEnvelope.Error.Details.JobID).Scan(&failedStatus); err != nil {
		t.Fatal(err)
	}
	if failedStatus != "failed" {
		t.Fatal("failed SSH connection must be recorded as a failed discovery job")
	}
	var createdResources int
	if err := pool.QueryRow(ctx,
		`SELECT count(*) FROM resources WHERE metadata->>'ssh_target_id'=$1`,
		targetID).Scan(&createdResources); err != nil {
		t.Fatal(err)
	}
	if createdResources != 0 {
		t.Fatal("failed SSH discovery must not create an inventory resource")
	}
}
