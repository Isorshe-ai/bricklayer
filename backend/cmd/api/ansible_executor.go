package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	defaultAnsiblePlaybookRoot = "/opt/bricklayer/playbooks"
	maxAnsiblePlaybookSize     = 1024 * 1024
	maxAnsibleOutputSize       = 64 * 1024
)

type AnsibleAdapter struct {
	ID                       string `json:"id"`
	Name                     string `json:"name"`
	PlaybookPath             string `json:"playbook_path"`
	VerificationPlaybookPath string `json:"verification_playbook_path"`
	RuntimePath              string `json:"runtime_path"`
	TimeoutSeconds           int    `json:"timeout_seconds"`
	Active                   bool   `json:"active"`
}

var (
	errAnsibleAdapterNotFound = errors.New("registered Ansible adapter not found")
	errAnsiblePlanChanged     = errors.New("registered Ansible adapter changed after approval")
)

type ansibleStageFailure struct {
	stage    string
	exitCode int
	timedOut bool
}

func (failure ansibleStageFailure) Error() string {
	if failure.timedOut {
		return fmt.Sprintf("Ansible %s playbook timed out", failure.stage)
	}
	return fmt.Sprintf("Ansible %s playbook failed with exit code %d", failure.stage, failure.exitCode)
}

type boundedAnsibleOutput struct {
	mu        sync.Mutex
	data      bytes.Buffer
	totalSize int
}

func (output *boundedAnsibleOutput) Write(value []byte) (int, error) {
	output.mu.Lock()
	defer output.mu.Unlock()
	output.totalSize += len(value)
	remaining := maxAnsibleOutputSize - output.data.Len()
	if remaining > 0 {
		if len(value) > remaining {
			_, _ = output.data.Write(value[:remaining])
		} else {
			_, _ = output.data.Write(value)
		}
	}
	return len(value), nil
}

func (output *boundedAnsibleOutput) summary() string {
	output.mu.Lock()
	defer output.mu.Unlock()
	sum := sha256.Sum256(output.data.Bytes())
	truncated := ""
	if output.totalSize > output.data.Len() {
		truncated = ", truncated"
	}
	return fmt.Sprintf("%d bytes captured%s; sha256 %s", output.totalSize, truncated, hex.EncodeToString(sum[:8]))
}

func ansiblePlaybookRoot() string {
	if root := strings.TrimSpace(os.Getenv("BRICKLAYER_ANSIBLE_PLAYBOOK_ROOT")); root != "" {
		return root
	}
	return defaultAnsiblePlaybookRoot
}

func resolveAnsiblePlaybook(root, requested string) (string, string, error) {
	if !filepath.IsAbs(requested) {
		return "", "", fmt.Errorf("playbook path must be absolute")
	}
	rootResolved, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", "", fmt.Errorf("resolve configured playbook root: %w", err)
	}
	playbookResolved, err := filepath.EvalSymlinks(requested)
	if err != nil {
		return "", "", fmt.Errorf("resolve playbook path: %w", err)
	}
	relative, err := filepath.Rel(rootResolved, playbookResolved)
	if err != nil || relative == "." || relative == ".." ||
		strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", "", fmt.Errorf("playbook must be inside the configured playbook root")
	}
	if ext := strings.ToLower(filepath.Ext(playbookResolved)); ext != ".yml" && ext != ".yaml" {
		return "", "", fmt.Errorf("playbook must use a .yml or .yaml extension")
	}
	info, err := os.Stat(playbookResolved)
	if err != nil {
		return "", "", fmt.Errorf("stat playbook: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxAnsiblePlaybookSize {
		return "", "", fmt.Errorf("playbook must be a regular file no larger than 1 MiB")
	}
	content, err := os.ReadFile(playbookResolved)
	if err != nil {
		return "", "", fmt.Errorf("read playbook: %w", err)
	}
	sum := sha256.Sum256(content)
	return playbookResolved, hex.EncodeToString(sum[:]), nil
}

func resolveAnsibleAdapterPlaybooks(root, remediationPath, verificationPath string) (string, string, string, string, error) {
	remediation, remediationHash, err := resolveAnsiblePlaybook(root, remediationPath)
	if err != nil {
		return "", "", "", "", fmt.Errorf("resolve remediation playbook: %w", err)
	}
	verification, verificationHash, err := resolveAnsiblePlaybook(root, verificationPath)
	if err != nil {
		return "", "", "", "", fmt.Errorf("resolve verification playbook: %w", err)
	}
	if remediation == verification {
		return "", "", "", "", fmt.Errorf("remediation and verification playbooks must be different files")
	}
	return remediation, remediationHash, verification, verificationHash, nil
}

func resolveAnsibleRuntime(requested string) (string, error) {
	if requested == "" {
		path, err := exec.LookPath("ansible-playbook")
		if err != nil {
			return "", fmt.Errorf("ansible-playbook runtime is unavailable")
		}
		requested = path
	}
	if !filepath.IsAbs(requested) || filepath.Base(requested) != "ansible-playbook" {
		return "", fmt.Errorf("runtime path must identify an absolute ansible-playbook executable")
	}
	path, err := filepath.EvalSymlinks(requested)
	if err != nil {
		return "", fmt.Errorf("resolve Ansible runtime: %w", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("stat Ansible runtime: %w", err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
		return "", fmt.Errorf("Ansible runtime must be an executable file")
	}
	if filepath.Base(path) != "ansible-playbook" {
		return "", fmt.Errorf("runtime path must resolve to ansible-playbook")
	}
	return path, nil
}

func validateAnsibleTarget(target string) error {
	if len(target) > 253 || strings.ContainsAny(target, "/\\,:") {
		return fmt.Errorf("Ansible target must be an IPv4 address or DNS hostname")
	}
	if ip := net.ParseIP(target); ip != nil {
		if ip.To4() == nil {
			return fmt.Errorf("Ansible IPv6 targets are not supported yet")
		}
		return nil
	}
	hostname := strings.TrimSuffix(target, ".")
	if hostname == "" {
		return fmt.Errorf("Ansible target is required")
	}
	for _, label := range strings.Split(hostname, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("Ansible target must be an IPv4 address or DNS hostname")
		}
		for _, character := range label {
			if !(character >= 'a' && character <= 'z') &&
				!(character >= 'A' && character <= 'Z') &&
				!(character >= '0' && character <= '9') && character != '-' {
				return fmt.Errorf("Ansible target must be an IPv4 address or DNS hostname")
			}
		}
	}
	return nil
}

func validateAnsibleExpectedOutcome(expected map[string]interface{}) error {
	if len(expected) == 0 || len(expected) > 16 {
		return fmt.Errorf("Ansible expected outcome must contain between 1 and 16 values")
	}
	for key, value := range expected {
		text, ok := value.(string)
		if !ok || key == "" || len(key) > 64 || len(text) > 128 ||
			strings.ContainsAny(key+text, "\r\n\x00") {
			return fmt.Errorf("Ansible expected outcome must contain short string values")
		}
	}
	return nil
}

func (s *Store) prepareAnsiblePlanParameters(ctx context.Context, organisationID, adapterID string) (map[string]interface{}, error) {
	var adapter AnsibleAdapter
	err := s.db.QueryRow(ctx,
		`SELECT id::text,name,playbook_path,verification_playbook_path,COALESCE(runtime_path,''),
		        timeout_seconds,active
		 FROM ansible_adapters WHERE id=$1 AND organisation_id=$2`,
		adapterID, organisationID).Scan(
		&adapter.ID, &adapter.Name, &adapter.PlaybookPath, &adapter.VerificationPlaybookPath,
		&adapter.RuntimePath, &adapter.TimeoutSeconds, &adapter.Active)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, errAnsibleAdapterNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("load registered Ansible adapter: %w", err)
	}
	if !adapter.Active {
		return nil, errAnsibleAdapterNotFound
	}
	playbook, playbookHash, verification, verificationHash, err := resolveAnsibleAdapterPlaybooks(
		ansiblePlaybookRoot(), adapter.PlaybookPath, adapter.VerificationPlaybookPath)
	if err != nil {
		return nil, fmt.Errorf("registered playbooks are unavailable: %w", err)
	}
	runtime, err := resolveAnsibleRuntime(adapter.RuntimePath)
	if err != nil {
		return nil, err
	}
	if adapter.TimeoutSeconds < 1 || adapter.TimeoutSeconds > 3600 {
		return nil, fmt.Errorf("registered Ansible timeout is invalid")
	}
	return map[string]interface{}{
		"adapter_id":                   adapter.ID,
		"playbook_path":                playbook,
		"playbook_sha256":              playbookHash,
		"verification_playbook_path":   verification,
		"verification_playbook_sha256": verificationHash,
		"runtime_path":                 runtime,
		"timeout_seconds":              adapter.TimeoutSeconds,
	}, nil
}

func validateAnsiblePlanSnapshot(parameters map[string]interface{}) error {
	if fmtString(parameters["adapter_id"]) == "" ||
		fmtString(parameters["playbook_path"]) == "" ||
		fmtString(parameters["verification_playbook_path"]) == "" ||
		fmtString(parameters["runtime_path"]) == "" {
		return fmt.Errorf("Ansible plan requires a registered adapter snapshot")
	}
	for _, field := range []string{"playbook_sha256", "verification_playbook_sha256"} {
		hash, err := hex.DecodeString(fmtString(parameters[field]))
		if err != nil || len(hash) != sha256.Size {
			return fmt.Errorf("Ansible plan contains an invalid playbook digest")
		}
	}
	if !filepath.IsAbs(fmtString(parameters["playbook_path"])) ||
		!filepath.IsAbs(fmtString(parameters["verification_playbook_path"])) ||
		!filepath.IsAbs(fmtString(parameters["runtime_path"])) {
		return fmt.Errorf("Ansible plan paths must be absolute")
	}
	if timeout := ansibleTimeout(parameters["timeout_seconds"]); timeout < 1 || timeout > 3600 {
		return fmt.Errorf("Ansible plan timeout is invalid")
	}
	return nil
}

func ansibleTimeout(value interface{}) int {
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case int:
		return typed
	default:
		return 0
	}
}

func ansibleProcessEnvironment() []string {
	environment := []string{
		"PATH=" + os.Getenv("PATH"),
		"ANSIBLE_CONFIG=/dev/null",
		"ANSIBLE_HOST_KEY_CHECKING=True",
		"ANSIBLE_NOCOLOR=1",
		"ANSIBLE_DISPLAY_ARGS_TO_STDOUT=False",
	}
	if home, err := os.UserHomeDir(); err == nil {
		environment = append(environment, "HOME="+home)
	}
	if socket := os.Getenv("SSH_AUTH_SOCK"); socket != "" {
		environment = append(environment, "SSH_AUTH_SOCK="+socket)
	}
	return environment
}

func runAnsiblePlaybooks(
	parent context.Context,
	runtimePath, playbookPath, verificationPath, target string,
	expected map[string]interface{},
	timeout time.Duration,
) (string, string, string, error) {
	if err := validateAnsibleTarget(target); err != nil {
		return "", "", "", err
	}
	if err := validateAnsibleExpectedOutcome(expected); err != nil {
		return "", "", "", err
	}
	runtimePath, err := resolveAnsibleRuntime(runtimePath)
	if err != nil {
		return "", "", "", err
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	output := &boundedAnsibleOutput{}
	extraVars, err := json.Marshal(map[string]interface{}{
		"bricklayer_expected_outcome": expected,
	})
	if err != nil {
		return "", "", "", fmt.Errorf("encode Ansible expected outcome: %w", err)
	}
	args := func(playbook string) []string {
		return []string{
			"--inventory", target + ",",
			"--limit", target,
			"--timeout", "10",
			"--extra-vars", string(extraVars),
			playbook,
		}
	}
	run := func(stage, playbook string) error {
		command := exec.CommandContext(ctx, runtimePath, args(playbook)...)
		command.Dir = filepath.Dir(playbook)
		command.Env = ansibleProcessEnvironment()
		command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		command.Cancel = func() error {
			if command.Process == nil {
				return nil
			}
			err := syscall.Kill(-command.Process.Pid, syscall.SIGKILL)
			if errors.Is(err, syscall.ESRCH) {
				return nil
			}
			return err
		}
		command.WaitDelay = 2 * time.Second
		command.Stdout = output
		command.Stderr = output
		err := command.Run()
		if err == nil {
			return nil
		}
		exitCode := -1
		var exitError *exec.ExitError
		if errors.As(err, &exitError) {
			exitCode = exitError.ExitCode()
		}
		return ansibleStageFailure{
			stage: stage, exitCode: exitCode,
			timedOut: errors.Is(ctx.Err(), context.DeadlineExceeded),
		}
	}
	if err := run("remediation", playbookPath); err != nil {
		return "failed", "Ansible remediation failed: " + err.Error() + "; " + output.summary(), "inconclusive", err
	}
	if err := run("verification", verificationPath); err != nil {
		return "verification_failed", "Ansible verification failed: " + err.Error() + "; " + output.summary(), "failed", err
	}
	return "verified", "Ansible remediation and verification succeeded; " + output.summary(), "passed", nil
}

func (s *Store) executeAnsibleApprovedPlan(
	ctx context.Context,
	organisationID, userID, planID, idempotencyKey, correlationID string,
) (Execution, error) {
	if len(idempotencyKey) > 200 {
		return Execution{}, fmt.Errorf("idempotency key exceeds the 200 character limit")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Execution{}, err
	}
	defer tx.Rollback(ctx)

	var existingID, existingPlanID, existingStatus, existingOutput, existingKey, existingAdapter string
	var existingStarted time.Time
	err = tx.QueryRow(ctx,
		`SELECT id::text,plan_id::text,status,idempotency_key,COALESCE(output_summary,''),adapter,started_at
		 FROM executions WHERE organisation_id=$1 AND idempotency_key=$2`,
		organisationID, idempotencyKey).Scan(
		&existingID, &existingPlanID, &existingStatus, &existingKey, &existingOutput, &existingAdapter, &existingStarted)
	if err == nil {
		if existingPlanID != planID {
			return Execution{}, errIdempotencyKeyConflict
		}
		if err := tx.Commit(ctx); err != nil {
			return Execution{}, err
		}
		return Execution{
			ID: existingID, PlanID: existingPlanID, Status: existingStatus, Adapter: existingAdapter,
			IdempotencyKey: existingKey, StartedAt: existingStarted, Output: existingOutput,
		}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return Execution{}, err
	}

	var plan Plan
	var parametersJSON, expectedJSON []byte
	var creatorID, storedPlanHash string
	err = tx.QueryRow(ctx,
		`SELECT id::text,finding_id::text,resource_id::text,adapter,action_type,plan_version,
		        parameters,expected_outcome,status,expires_at,COALESCE(creator_id::text,''),COALESCE(plan_hash,'')
		 FROM remediation_plans
		 WHERE id=$1 AND organisation_id=$2
		 FOR UPDATE`,
		planID, organisationID).Scan(
		&plan.ID, &plan.FindingID, &plan.ResourceID, &plan.Adapter, &plan.ActionType,
		&plan.Version, &parametersJSON, &expectedJSON, &plan.Status, &plan.ExpiresAt,
		&creatorID, &storedPlanHash)
	if err != nil {
		return Execution{}, err
	}
	if plan.Adapter != "ansible" || plan.Status != "approved" || !plan.ExpiresAt.After(time.Now().UTC()) {
		return Execution{}, errApprovalRequired
	}
	if err := json.Unmarshal(parametersJSON, &plan.Parameters); err != nil {
		return Execution{}, err
	}
	if err := json.Unmarshal(expectedJSON, &plan.ExpectedOutcome); err != nil {
		return Execution{}, err
	}
	if remediationPlanHash(plan) != storedPlanHash {
		return Execution{}, errAnsiblePlanChanged
	}
	if err := validateRemediationPlan(plan); err != nil {
		return Execution{}, errAnsiblePlanChanged
	}

	var approvalDecision, approverID string
	var approvalVersion int
	err = tx.QueryRow(ctx,
		`SELECT decision,plan_version,COALESCE(approver_id::text,'')
		 FROM approvals WHERE plan_id=$1 ORDER BY decided_at DESC LIMIT 1`,
		planID).Scan(&approvalDecision, &approvalVersion, &approverID)
	if err != nil || approvalDecision != "approved" || approvalVersion != plan.Version ||
		creatorID == "" || approverID == "" || approverID == creatorID {
		return Execution{}, errApprovalRequired
	}

	adapterID := fmtString(plan.Parameters["adapter_id"])
	var adapter AnsibleAdapter
	err = tx.QueryRow(ctx,
		`SELECT id::text,name,playbook_path,verification_playbook_path,COALESCE(runtime_path,''),
		        timeout_seconds,active
		 FROM ansible_adapters WHERE id=$1 AND organisation_id=$2`,
		adapterID, organisationID).Scan(
		&adapter.ID, &adapter.Name, &adapter.PlaybookPath, &adapter.VerificationPlaybookPath,
		&adapter.RuntimePath, &adapter.TimeoutSeconds, &adapter.Active)
	if err != nil || !adapter.Active {
		return Execution{}, errAdapterUnavailable
	}
	playbook, playbookHash, verification, verificationHash, err := resolveAnsibleAdapterPlaybooks(
		ansiblePlaybookRoot(), adapter.PlaybookPath, adapter.VerificationPlaybookPath)
	if err != nil {
		return Execution{}, errAnsiblePlanChanged
	}
	runtime, err := resolveAnsibleRuntime(adapter.RuntimePath)
	if err != nil {
		return Execution{}, errAdapterUnavailable
	}
	if playbook != fmtString(plan.Parameters["playbook_path"]) ||
		playbookHash != fmtString(plan.Parameters["playbook_sha256"]) ||
		verification != fmtString(plan.Parameters["verification_playbook_path"]) ||
		verificationHash != fmtString(plan.Parameters["verification_playbook_sha256"]) ||
		runtime != fmtString(plan.Parameters["runtime_path"]) ||
		adapter.TimeoutSeconds != ansibleTimeout(plan.Parameters["timeout_seconds"]) {
		return Execution{}, errAnsiblePlanChanged
	}

	var address, hostname string
	err = tx.QueryRow(ctx,
		`SELECT COALESCE(primary_ip,''),COALESCE(hostname,'')
		 FROM resources WHERE id=$1 AND organisation_id=$2 FOR UPDATE`,
		plan.ResourceID, organisationID).Scan(&address, &hostname)
	if err != nil {
		return Execution{}, err
	}
	target := address
	if validateAnsibleTarget(target) != nil {
		target = hostname
	}
	if err := validateAnsibleTarget(target); err != nil {
		return Execution{}, fmt.Errorf("resource has no supported Ansible target")
	}
	var pendingTasks int
	err = tx.QueryRow(ctx,
		`SELECT count(*) FROM agent_tasks
		 WHERE organisation_id=$1 AND resource_id=$2 AND status IN ('queued','leased') AND expires_at>NOW()`,
		organisationID, plan.ResourceID).Scan(&pendingTasks)
	if err != nil {
		return Execution{}, err
	}
	if pendingTasks > 0 {
		return Execution{}, errResourceBusy
	}
	var activeLocks int
	err = tx.QueryRow(ctx,
		`SELECT count(*) FROM remediation_locks WHERE resource_id=$1 AND expires_at>NOW()`,
		plan.ResourceID).Scan(&activeLocks)
	if err != nil {
		return Execution{}, err
	}
	if activeLocks > 0 {
		return Execution{}, errResourceBusy
	}

	startedAt := time.Now().UTC()
	execution := Execution{
		ID: id("exec"), PlanID: planID, Status: "running", Adapter: "ansible",
		IdempotencyKey: idempotencyKey, StartedAt: startedAt,
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO executions (id,organisation_id,plan_id,status,idempotency_key,started_at,adapter,actor_id,correlation_id)
		 VALUES ($1,$2,$3,'running',$4,$5,'ansible',$6,$7)`,
		execution.ID, organisationID, planID, idempotencyKey, startedAt, userID, correlationID)
	if err != nil {
		return Execution{}, err
	}
	lockExpiry := startedAt.Add(time.Duration(adapter.TimeoutSeconds+30) * time.Second)
	lockTag, err := tx.Exec(ctx,
		`INSERT INTO remediation_locks (resource_id,execution_id,expires_at)
		 VALUES ($1,$2,$3)
		 ON CONFLICT (resource_id) DO UPDATE SET execution_id=EXCLUDED.execution_id,
		 acquired_at=NOW(),expires_at=EXCLUDED.expires_at
		 WHERE remediation_locks.expires_at<=NOW()`,
		plan.ResourceID, execution.ID, lockExpiry)
	if err != nil {
		return Execution{}, err
	}
	if lockTag.RowsAffected() != 1 {
		return Execution{}, errResourceBusy
	}
	_, err = tx.Exec(ctx,
		`UPDATE remediation_plans SET status='running',updated_at=$1
		 WHERE id=$2 AND organisation_id=$3 AND status='approved'`,
		startedAt, planID, organisationID)
	if err != nil {
		return Execution{}, err
	}
	startMetadata, _ := json.Marshal(map[string]string{
		"adapter_id": adapter.ID, "target": target, "status": "running",
		"playbook_sha256": playbookHash, "verification_playbook_sha256": verificationHash,
	})
	_, err = tx.Exec(ctx,
		`INSERT INTO audit_events (organisation_id,actor_type,actor_id,action,target_type,target_id,correlation_id,metadata)
		 VALUES ($1,'user',$2,'remediation.ansible_started','execution',$3,$4,$5)`,
		organisationID, userID, execution.ID, correlationID, startMetadata)
	if err != nil {
		return Execution{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Execution{}, err
	}

	status, output, verificationStatus, runErr := runAnsiblePlaybooks(
		context.Background(), runtime, playbook, verification, target, plan.ExpectedOutcome,
		time.Duration(adapter.TimeoutSeconds)*time.Second,
	)
	completedAt := time.Now().UTC()
	execution.Status = status
	execution.Output = output
	execution.CompletedAt = &completedAt

	completionCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	completionTx, err := s.db.Begin(completionCtx)
	if err != nil {
		return Execution{}, err
	}
	defer completionTx.Rollback(completionCtx)
	errorSummary := ""
	if runErr != nil {
		errorSummary = output
	}
	_, err = completionTx.Exec(completionCtx,
		`UPDATE executions SET status=$1,completed_at=$2,output_summary=$3,error_summary=$4
		 WHERE id=$5 AND organisation_id=$6`,
		status, completedAt, output, errorSummary, execution.ID, organisationID)
	if err != nil {
		return Execution{}, err
	}
	_, err = completionTx.Exec(completionCtx,
		`UPDATE remediation_plans SET status=$1,updated_at=$2
		 WHERE id=$3 AND organisation_id=$4`,
		status, completedAt, planID, organisationID)
	if err != nil {
		return Execution{}, err
	}
	if status == "verified" {
		_, err = completionTx.Exec(completionCtx,
			`UPDATE findings SET status='resolved',resolution_time=$1
			 WHERE id=$2 AND organisation_id=$3`,
			completedAt, plan.FindingID, organisationID)
		if err != nil {
			return Execution{}, err
		}
	}
	expectedJSON, err = json.Marshal(plan.ExpectedOutcome)
	if err != nil {
		return Execution{}, err
	}
	evidenceJSON, err := json.Marshal(map[string]string{
		"adapter_id": adapter.ID, "target": target, "playbook_sha256": playbookHash,
		"verification_playbook_sha256": verificationHash,
	})
	if err != nil {
		return Execution{}, err
	}
	_, err = completionTx.Exec(completionCtx,
		`INSERT INTO verifications (execution_id,organisation_id,status,observed_state,expected_state,evidence,verified_at)
		 VALUES ($1,$2,$3,'{}',$4,$5,$6)`,
		execution.ID, organisationID, verificationStatus, expectedJSON, evidenceJSON, completedAt)
	if err != nil {
		return Execution{}, err
	}
	metadata, _ := json.Marshal(map[string]string{"status": status, "verification": verificationStatus})
	_, err = completionTx.Exec(completionCtx,
		`INSERT INTO audit_events (organisation_id,actor_type,actor_id,action,target_type,target_id,correlation_id,metadata)
		 VALUES ($1,'user',$2,$3,'execution',$4,$5,$6)`,
		organisationID, userID, "remediation."+status, execution.ID, correlationID, metadata)
	if err != nil {
		return Execution{}, err
	}
	_, err = completionTx.Exec(completionCtx,
		`DELETE FROM remediation_locks WHERE resource_id=$1 AND execution_id=$2`,
		plan.ResourceID, execution.ID)
	if err != nil {
		return Execution{}, err
	}
	if err := completionTx.Commit(completionCtx); err != nil {
		return Execution{}, err
	}
	return execution, nil
}
