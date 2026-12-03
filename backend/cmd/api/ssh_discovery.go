package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/crypto/ssh"
)

const sshDiscoveryOutputLimit = 32 * 1024

type sshDiscoveryInput struct {
	Address      string
	Port         int
	Username     string
	Password     string
	PrivateKey   string
	Passphrase   string
	KnownHostKey string
}

type sshDiscoveryPayload struct {
	Name          string `json:"name"`
	EnvironmentID string `json:"environment_id"`
	Hostname      string `json:"hostname"`
	Address       string `json:"address"`
	Port          int    `json:"port"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	PrivateKey    string `json:"private_key"`
	Passphrase    string `json:"passphrase"`
	KnownHostKey  string `json:"known_host_key"`
}

type sshObservation struct {
	Type  string      `json:"type"`
	Key   string      `json:"key"`
	Value interface{} `json:"value"`
}

type sshDiscoveryResult struct {
	Hostname        string           `json:"hostname"`
	MachineID       string           `json:"machine_id,omitempty"`
	OS              string           `json:"os"`
	OperatingSystem string           `json:"operating_system"`
	OSVersion       string           `json:"os_version"`
	Kernel          string           `json:"kernel"`
	Architecture    string           `json:"architecture"`
	Observations    []sshObservation `json:"observations"`
}

type boundedBuffer struct {
	data     []byte
	limit    int
	overflow bool
}

func (b *boundedBuffer) Write(data []byte) (int, error) {
	n := len(data)
	remaining := b.limit - len(b.data)
	if remaining <= 0 {
		b.overflow = true
		return n, nil
	}
	if len(data) > remaining {
		b.data = append(b.data, data[:remaining]...)
		b.overflow = true
		return n, nil
	}
	b.data = append(b.data, data...)
	return n, nil
}

func discoverSSH(ctx context.Context, input sshDiscoveryInput) (sshDiscoveryResult, error) {
	var result sshDiscoveryResult
	if input.Username == "" || len(input.Username) > 128 ||
		strings.TrimSpace(input.Username) != input.Username || strings.ContainsAny(input.Username, " \t\r\n\x00") {
		return result, errors.New("SSH username is invalid")
	}
	if input.Address == "" || strings.TrimSpace(input.Address) != input.Address ||
		len(input.Address) > 253 || strings.ContainsAny(input.Address, " \t\r\n/\\\x00") {
		return result, errors.New("SSH address is invalid")
	}
	if input.Port == 0 {
		input.Port = 22
	}
	if input.Port < 1 || input.Port > 65535 {
		return result, errors.New("SSH port must be between 1 and 65535")
	}
	if (input.Password == "") == (input.PrivateKey == "") {
		return result, errors.New("provide exactly one SSH password or private key")
	}

	expectedHostKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(input.KnownHostKey))
	if err != nil || expectedHostKey == nil {
		return result, errors.New("known-host key must be a valid OpenSSH public key")
	}

	authMethods := make([]ssh.AuthMethod, 0, 1)
	if input.Password != "" {
		authMethods = append(authMethods, ssh.Password(input.Password))
	} else {
		signer, parseErr := ssh.ParsePrivateKey([]byte(input.PrivateKey))
		if parseErr != nil && input.Passphrase != "" {
			signer, parseErr = ssh.ParsePrivateKeyWithPassphrase([]byte(input.PrivateKey), []byte(input.Passphrase))
		}
		if parseErr != nil {
			return result, errors.New("SSH private key could not be parsed; check the key and passphrase")
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}

	address := net.JoinHostPort(strings.Trim(input.Address, "[]"), strconv.Itoa(input.Port))
	dialer := net.Dialer{Timeout: 8 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return result, fmt.Errorf("SSH connection failed: %w", err)
	}
	if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		conn.Close()
		return result, fmt.Errorf("SSH connection setup failed: %w", err)
	}
	config := &ssh.ClientConfig{
		User:            input.Username,
		Auth:            authMethods,
		HostKeyCallback: ssh.FixedHostKey(expectedHostKey),
		Timeout:         8 * time.Second,
	}
	clientConn, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if err != nil {
		conn.Close()
		return result, fmt.Errorf("SSH handshake failed: %w", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		clientConn.Close()
		return result, fmt.Errorf("SSH connection setup failed: %w", err)
	}
	client := ssh.NewClient(clientConn, channels, requests)
	defer client.Close()

	read := func(command string, required bool) (string, error) {
		value, commandErr := runSSHDiscoveryCommand(ctx, client, command)
		if commandErr != nil && required {
			return "", commandErr
		}
		return strings.TrimSpace(string(value)), nil
	}
	hostname, err := read("hostname", true)
	if err != nil {
		return result, err
	}
	osName, err := read("uname -s", true)
	if err != nil {
		return result, err
	}
	if !strings.EqualFold(osName, "Linux") {
		return result, errors.New("SSH discovery currently supports Linux hosts only")
	}
	kernel, err := read("uname -r", true)
	if err != nil {
		return result, err
	}
	architecture, err := read("uname -m", true)
	if err != nil {
		return result, err
	}
	machineID, _ := read("cat /etc/machine-id", false)
	osRelease, _ := read("cat /etc/os-release", false)
	cpuCores, _ := read("getconf _NPROCESSORS_ONLN", false)
	memoryKB, _ := read("awk '/^MemTotal:/ {print $2}' /proc/meminfo", false)
	sshSettings, _ := read("sshd -T", false)

	osValues := parseOSRelease(osRelease)
	result.Hostname = hostname
	result.MachineID = machineID
	result.OS = osName
	result.OperatingSystem = osValues["NAME"]
	result.OSVersion = osValues["VERSION_ID"]
	result.Kernel = kernel
	result.Architecture = architecture
	result.Observations = []sshObservation{
		{Type: "system", Key: "hostname", Value: hostname},
		{Type: "system", Key: "machine_id", Value: machineID},
		{Type: "system", Key: "os", Value: map[string]string{"name": result.OperatingSystem, "version": result.OSVersion}},
		{Type: "system", Key: "kernel", Value: kernel},
		{Type: "system", Key: "architecture", Value: architecture},
	}
	if parsedCores, parseErr := strconv.Atoi(cpuCores); parseErr == nil && parsedCores > 0 {
		result.Observations = append(result.Observations, sshObservation{Type: "hardware", Key: "cpu_cores", Value: parsedCores})
	}
	if parsedMemory, parseErr := strconv.ParseUint(memoryKB, 10, 64); parseErr == nil && parsedMemory > 0 {
		result.Observations = append(result.Observations, sshObservation{Type: "hardware", Key: "memory_kb", Value: parsedMemory})
	}
	for key, value := range parseSSHDSettings(sshSettings) {
		result.Observations = append(result.Observations, sshObservation{Type: "security", Key: key, Value: value})
	}
	return result, nil
}

func runSSHDiscoveryCommand(ctx context.Context, client *ssh.Client, command string) ([]byte, error) {
	session, err := client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("SSH session could not be opened: %w", err)
	}
	defer session.Close()

	stdout := &boundedBuffer{limit: sshDiscoveryOutputLimit}
	stderr := &boundedBuffer{limit: 4 * 1024}
	session.Stdout = stdout
	session.Stderr = stderr
	done := make(chan error, 1)
	go func() {
		done <- session.Run(command)
	}()
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case err := <-done:
		if stdout.overflow || stderr.overflow {
			return nil, errors.New("SSH discovery command output exceeded the safety limit")
		}
		if err != nil {
			return nil, fmt.Errorf("SSH discovery command failed: %w", err)
		}
		return stdout.data, nil
	case <-ctx.Done():
		_ = client.Close()
		return nil, fmt.Errorf("SSH discovery was cancelled: %w", ctx.Err())
	case <-timer.C:
		_ = client.Close()
		return nil, errors.New("SSH discovery command timed out")
	}
}

func parseOSRelease(content string) map[string]string {
	values := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "NAME", "VERSION_ID":
			values[key] = strings.Trim(strings.TrimSpace(value), "\"'")
		}
	}
	return values
}

func parseSSHDSettings(content string) map[string]string {
	settings := make(map[string]string)
	for _, line := range strings.Split(content, "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "passwordauthentication":
			settings["PasswordAuthentication"] = strings.ToLower(fields[1])
		case "permitrootlogin":
			settings["PermitRootLogin"] = strings.ToLower(fields[1])
		}
	}
	return settings
}

func (s *Store) persistSSHDiscovery(
	ctx context.Context,
	organisationID, environmentID, targetID, jobID, name, address string,
	result sshDiscoveryResult,
) (string, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)

	resourceID := ""
	if result.MachineID != "" {
		err = tx.QueryRow(ctx,
			`SELECT id::text FROM resources
			 WHERE organisation_id=$1 AND machine_id=$2
			 ORDER BY created_at LIMIT 1 FOR UPDATE`,
			organisationID, result.MachineID).Scan(&resourceID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
	}
	if resourceID == "" {
		err = tx.QueryRow(ctx,
			`SELECT id::text FROM resources
			 WHERE organisation_id=$1 AND metadata->>'ssh_target_id'=$2
			 FOR UPDATE`,
			organisationID, targetID).Scan(&resourceID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
	}
	if resourceID == "" {
		err = tx.QueryRow(ctx,
			`SELECT id::text FROM resources
			 WHERE organisation_id=$1 AND discovery_method='ssh'
			   AND hostname=$2 AND primary_ip=$3
			 ORDER BY created_at LIMIT 1 FOR UPDATE`,
			organisationID, result.Hostname, address).Scan(&resourceID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return "", err
		}
	}
	if resourceID == "" {
		resourceID = id("resource")
		metadata, marshalErr := json.Marshal(map[string]string{"discovery_source": "ssh", "ssh_target_id": targetID})
		if marshalErr != nil {
			return "", marshalErr
		}
		_, err = tx.Exec(ctx,
			`INSERT INTO resources
			 (id,organisation_id,environment_id,name,hostname,primary_ip,machine_id,discovery_method,status,metadata,last_discovery)
			 VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,''),'ssh','healthy',$8,NOW())`,
			resourceID, organisationID, environmentID, name, result.Hostname, address, result.MachineID, metadata)
	} else {
		metadata, marshalErr := json.Marshal(map[string]string{"ssh_target_id": targetID})
		if marshalErr != nil {
			return "", marshalErr
		}
		_, err = tx.Exec(ctx,
			`UPDATE resources
			 SET hostname=$1,primary_ip=$2,machine_id=COALESCE(NULLIF($3,''),machine_id),
			     status='healthy',last_discovery=NOW(),
			     discovery_method=CASE WHEN discovery_method='agent' THEN 'agent' ELSE 'ssh' END,
			     metadata=COALESCE(metadata,'{}'::jsonb)||$4::jsonb
			 WHERE id=$5 AND organisation_id=$6`,
			result.Hostname, address, result.MachineID, metadata, resourceID, organisationID)
	}
	if err != nil {
		return "", err
	}

	observedAt := time.Now().UTC()
	for _, observation := range result.Observations {
		value, marshalErr := json.Marshal(observation.Value)
		if marshalErr != nil {
			return "", marshalErr
		}
		_, err = tx.Exec(ctx,
			`INSERT INTO observations
			 (organisation_id,resource_id,observation_type,observation_key,value,source,observed_at)
			 VALUES ($1,$2,$3,$4,$5,'ssh',$6)`,
			organisationID, resourceID, observation.Type, observation.Key, value, observedAt)
		if err != nil {
			return "", err
		}
	}
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return "", err
	}
	_, err = tx.Exec(ctx,
		`UPDATE discovery_jobs SET resource_id=$1,status='completed',result=$2,completed_at=$3
		 WHERE id=$4 AND organisation_id=$5`,
		resourceID, resultJSON, observedAt, jobID, organisationID)
	if err != nil {
		return "", err
	}
	if err := tx.Commit(ctx); err != nil {
		return "", err
	}
	return resourceID, nil
}

func (s *Store) handleSSHDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
		return
	}
	user, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if user.Role != "owner" && user.Role != "administrator" && user.Role != "operator" && user.Role != "admin" {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Operator role or higher is required for SSH discovery.", nil)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
	var payload sshDiscoveryPayload
	if !decode(w, r, &payload) {
		return
	}
	payload.Name = strings.TrimSpace(payload.Name)
	payload.Hostname = strings.TrimSpace(payload.Hostname)
	payload.Address = strings.TrimSpace(payload.Address)
	payload.Username = strings.TrimSpace(payload.Username)
	payload.KnownHostKey = strings.TrimSpace(payload.KnownHostKey)
	if payload.Name == "" || payload.EnvironmentID == "" || payload.Hostname == "" || payload.Username == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Name, environment, hostname, and username are required.", nil)
		return
	}
	if payload.KnownHostKey == "" {
		writeError(w, r, http.StatusBadRequest, "HOST_KEY_REQUIRED", "A verified known-host key is required.", nil)
		return
	}
	if payload.Address == "" {
		payload.Address = payload.Hostname
	}
	if payload.Port == 0 {
		payload.Port = 22
	}
	if payload.Port < 1 || payload.Port > 65535 {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "SSH port must be between 1 and 65535.", nil)
		return
	}
	if (payload.Password == "") == (payload.PrivateKey == "") {
		writeError(w, r, http.StatusBadRequest, "INVALID_CREDENTIAL", "Provide exactly one SSH password or private key.", nil)
		return
	}
	var environmentCount int
	if err := s.db.QueryRow(r.Context(),
		`SELECT count(*) FROM environments WHERE id=$1 AND organisation_id=$2`,
		payload.EnvironmentID, user.OrganisationID).Scan(&environmentCount); err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to validate the environment.", nil)
		return
	}
	if environmentCount != 1 {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Environment does not belong to your organisation.", nil)
		return
	}

	targetID := id("ssh")
	jobID := id("job")
	target, err := json.Marshal(map[string]interface{}{
		"target_id": targetID, "hostname": payload.Hostname, "address": payload.Address,
		"port": payload.Port, "username": payload.Username,
	})
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "ENCODING_ERROR", "Unable to prepare SSH discovery.", nil)
		return
	}
	tx, err := s.db.Begin(r.Context())
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to start SSH discovery.", nil)
		return
	}
	defer tx.Rollback(r.Context())
	_, err = tx.Exec(r.Context(),
		`INSERT INTO ssh_targets
		 (id,organisation_id,environment_id,name,hostname,address,port,username,credential_reference,known_host_key)
		 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,NULL,$9)`,
		targetID, user.OrganisationID, payload.EnvironmentID, payload.Name, payload.Hostname,
		payload.Address, payload.Port, payload.Username, payload.KnownHostKey)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to register SSH target.", nil)
		return
	}
	_, err = tx.Exec(r.Context(),
		`INSERT INTO discovery_jobs (id,organisation_id,environment_id,discovery_method,status,target,started_at)
		 VALUES ($1,$2,$3,'ssh','running',$4,NOW())`,
		jobID, user.OrganisationID, payload.EnvironmentID, target)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to create the SSH discovery job.", nil)
		return
	}
	if err := tx.Commit(r.Context()); err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to register SSH discovery.", nil)
		return
	}

	discoveryCtx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	result, err := discoverSSH(discoveryCtx, sshDiscoveryInput{
		Address: payload.Address, Port: payload.Port, Username: payload.Username,
		Password: payload.Password, PrivateKey: payload.PrivateKey, Passphrase: payload.Passphrase,
		KnownHostKey: payload.KnownHostKey,
	})
	writeCtx, cancelWrite := context.WithTimeout(context.WithoutCancel(r.Context()), 5*time.Second)
	defer cancelWrite()
	if err != nil {
		_, updateErr := s.db.Exec(writeCtx,
			`UPDATE discovery_jobs SET status='failed',error_summary=$1,completed_at=NOW()
			 WHERE id=$2 AND organisation_id=$3`,
			err.Error(), jobID, user.OrganisationID)
		if updateErr != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "SSH discovery failed and its job status could not be saved.", map[string]string{"job_id": jobID})
			return
		}
		s.auditEvent(user.Email, "discovery.ssh_failed", "discovery_job", jobID, requestID(r), map[string]string{"hostname": payload.Hostname, "error": err.Error()})
		writeError(w, r, http.StatusBadGateway, "SSH_DISCOVERY_FAILED", "SSH discovery failed: "+err.Error(), map[string]string{"job_id": jobID})
		return
	}
	resourceID, err := s.persistSSHDiscovery(
		writeCtx, user.OrganisationID, payload.EnvironmentID, targetID, jobID,
		payload.Name, payload.Address, result,
	)
	if err != nil {
		_, updateErr := s.db.Exec(writeCtx,
			`UPDATE discovery_jobs SET status='failed',error_summary='Unable to persist discovery results',completed_at=NOW()
			 WHERE id=$1 AND organisation_id=$2`,
			jobID, user.OrganisationID)
		if updateErr != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Discovery results could not be saved, and the failed job status could not be recorded.", map[string]string{"job_id": jobID})
			return
		}
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to save SSH discovery results.", map[string]string{"job_id": jobID})
		return
	}
	s.auditEvent(user.Email, "discovery.ssh_completed", "discovery_job", jobID, requestID(r), map[string]string{"hostname": result.Hostname, "resource_id": resourceID})
	writeJSON(w, r, http.StatusOK, map[string]interface{}{
		"id": jobID, "resource_id": resourceID, "target_id": targetID, "status": "completed", "result": result,
	})
}
