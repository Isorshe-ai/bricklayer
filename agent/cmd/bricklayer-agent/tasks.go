package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const maxTaskResponseBytes = 32 * 1024

type AgentTask struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"task_type"`
	ExecutionID     string                 `json:"execution_id"`
	ExpiresAt       time.Time              `json:"expires_at"`
	ActionType      string                 `json:"action_type"`
	Parameters      map[string]interface{} `json:"parameters"`
	ExpectedOutcome map[string]interface{} `json:"expected_outcome"`
}

type TaskResult struct {
	Status        string            `json:"status"`
	Output        string            `json:"output"`
	ObservedState map[string]string `json:"observed_state"`
}

type taskEnvelope struct {
	Data []AgentTask `json:"data"`
}

func pollAgentTasks(client *http.Client, controlPlane, credential string) ([]AgentTask, error) {
	request, err := http.NewRequest(http.MethodGet, controlPlane+"/api/v1/agents/tasks", nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("X-Agent-Credential", credential)
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		return nil, fmt.Errorf("task poll HTTP %d", response.StatusCode)
	}
	var envelope taskEnvelope
	if err := json.NewDecoder(io.LimitReader(response.Body, maxTaskResponseBytes)).Decode(&envelope); err != nil {
		return nil, err
	}
	return envelope.Data, nil
}

func submitTaskResult(client *http.Client, controlPlane, credential string, task AgentTask, result TaskResult) error {
	_, err := postJSON(client, controlPlane+"/api/v1/agents/tasks/"+task.ID+"/result", credential, result)
	return err
}

func runAgentTask(task AgentTask) TaskResult {
	result := TaskResult{Status: "failed", ObservedState: map[string]string{}}
	if task.ID == "" || task.ExecutionID == "" || time.Now().UTC().After(task.ExpiresAt) {
		result.Output = "task is missing identity or has expired"
		return result
	}
	if task.Type != "execute_approved_action" {
		result.Output = "unsupported task type"
		return result
	}
	if task.ActionType != "ssh.disable_password_authentication" ||
		stringParameter(task.Parameters, "target") != "/etc/ssh/sshd_config" ||
		stringParameter(task.Parameters, "setting") != "PasswordAuthentication" ||
		stringParameter(task.Parameters, "value") != "no" ||
		stringParameter(task.ExpectedOutcome, "setting") != "PasswordAuthentication" ||
		stringParameter(task.ExpectedOutcome, "value") != "no" {
		result.Output = "unsupported or invalid approved action"
		return result
	}
	if err := applySSHPasswordAuthentication("/etc/ssh/sshd_config"); err != nil {
		result.Output = err.Error()
		return result
	}
	result.Status = "succeeded"
	result.Output = "SSH password authentication was disabled and verified with sshd -T."
	result.ObservedState["PasswordAuthentication"] = "no"
	return result
}

func stringParameter(values map[string]interface{}, key string) string {
	value, _ := values[key].(string)
	return value
}

func applySSHPasswordAuthentication(path string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("SSH remediation requires the agent to run with root privileges")
	}
	if runtime.GOOS != "linux" {
		return fmt.Errorf("SSH remediation is supported on Linux only")
	}
	mainInfo, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("cannot inspect SSH configuration: %w", err)
	}
	if !mainInfo.Mode().IsRegular() {
		return fmt.Errorf("SSH configuration must be a regular file")
	}
	mainConfig, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("cannot read SSH configuration: %w", err)
	}
	if len(mainConfig) > 1024*1024 {
		return fmt.Errorf("SSH configuration exceeds the 1 MiB safety limit")
	}
	target, err := sshConfigTarget(path, mainConfig)
	if err != nil {
		return err
	}
	original, exists, mode, err := readSSHConfigTarget(target)
	if err != nil {
		return err
	}
	updated, changed, err := setPasswordAuthentication(original)
	if err != nil {
		return err
	}
	if changed {
		if exists {
			if err := createSSHConfigBackup(target, original); err != nil {
				return err
			}
		}
		if err := writeConfigAtomically(target, updated, mode); err != nil {
			return fmt.Errorf("cannot update SSH configuration: %w", err)
		}
	}

	restore := func() error {
		if exists {
			return writeConfigAtomically(target, original, mode)
		}
		err := os.Remove(target)
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if _, err := runSSHD("-t", "-f", path); err != nil {
		restoreErr := restore()
		return fmt.Errorf("sshd configuration validation failed: %v (restore error: %v)", err, restoreErr)
	}
	effective, err := runSSHD("-T", "-f", path)
	if err != nil || !hasPasswordAuthenticationDisabled(effective) {
		restoreErr := restore()
		if err != nil {
			return fmt.Errorf("cannot verify effective SSH configuration: %v (restore error: %v)", err, restoreErr)
		}
		return fmt.Errorf("effective SSH configuration did not disable password authentication (restore error: %v)", restoreErr)
	}
	if err := reloadSSHService(); err != nil {
		restoreErr := restore()
		if changed && restoreErr == nil {
			restoreErr = reloadSSHService()
		}
		return fmt.Errorf("SSH service reload failed: %v (restore/reload error: %v)", err, restoreErr)
	}
	effective, err = runSSHD("-T", "-f", path)
	if err != nil || !hasPasswordAuthenticationDisabled(effective) {
		restoreErr := restore()
		if changed && restoreErr == nil {
			restoreErr = reloadSSHService()
		}
		if err != nil {
			return fmt.Errorf("post-reload SSH verification failed: %v (restore/reload error: %v)", err, restoreErr)
		}
		return fmt.Errorf("post-reload SSH verification did not match the desired setting (restore/reload error: %v)", restoreErr)
	}
	return nil
}

func sshConfigTarget(path string, mainConfig []byte) (string, error) {
	includePattern := filepath.Join(filepath.Dir(path), "sshd_config.d", "*.conf")
	hasInclude := false
	for _, line := range strings.Split(string(mainConfig), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		switch strings.ToLower(fields[0]) {
		case "match":
			return "", fmt.Errorf("SSH configuration with Match directives is not supported by this remediation")
		case "include":
			if len(fields) != 2 || filepath.Clean(fields[1]) != filepath.Clean(includePattern) || hasInclude {
				return "", fmt.Errorf("SSH configuration has an unsupported Include directive")
			}
			hasInclude = true
		}
	}
	if !hasInclude {
		return path, nil
	}
	target := filepath.Join(filepath.Dir(includePattern), "00-bricklayer.conf")
	info, err := os.Lstat(filepath.Dir(target))
	if err != nil {
		return "", fmt.Errorf("cannot inspect SSH configuration drop-in directory: %w", err)
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("SSH configuration drop-in path must be a regular directory")
	}
	if err := validateSSHDropIns(includePattern, target); err != nil {
		return "", err
	}
	return target, nil
}

func validateSSHDropIns(pattern, target string) error {
	files, err := filepath.Glob(pattern)
	if err != nil {
		return fmt.Errorf("cannot list SSH configuration drop-ins: %w", err)
	}
	if len(files) > 256 {
		return fmt.Errorf("SSH configuration contains too many drop-in files")
	}
	totalBytes := 0
	for _, path := range files {
		if filepath.Clean(path) == filepath.Clean(target) {
			continue
		}
		info, err := os.Lstat(path)
		if err != nil {
			return fmt.Errorf("cannot inspect SSH configuration drop-in: %w", err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("SSH configuration drop-ins must be regular files")
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("cannot read SSH configuration drop-in: %w", err)
		}
		totalBytes += len(data)
		if len(data) > 1024*1024 || totalBytes > 8*1024*1024 {
			return fmt.Errorf("SSH configuration drop-ins exceed the safety limit")
		}
		if hasSSHDirective(data, "Match") || hasSSHDirective(data, "Include") {
			return fmt.Errorf("SSH configuration drop-ins with Match or nested Include directives are not supported")
		}
	}
	return nil
}

func hasSSHDirective(data []byte, directive string) bool {
	for _, line := range strings.Split(string(data), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if strings.EqualFold(fields[0], directive) {
			return true
		}
	}
	return false
}

func readSSHConfigTarget(path string) ([]byte, bool, os.FileMode, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, false, 0644, nil
	}
	if err != nil {
		return nil, false, 0, fmt.Errorf("cannot inspect SSH setting file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, false, 0, fmt.Errorf("SSH setting file must be a regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, 0, fmt.Errorf("cannot read SSH setting file: %w", err)
	}
	if len(data) > 1024*1024 {
		return nil, false, 0, fmt.Errorf("SSH setting file exceeds the 1 MiB safety limit")
	}
	return data, true, info.Mode().Perm(), nil
}

func createSSHConfigBackup(path string, data []byte) error {
	backupPath := path + ".bricklayer.bak"
	backup, err := os.OpenFile(backupPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("cannot create one-time SSH configuration backup: %w", err)
	}
	if _, err := backup.Write(data); err != nil {
		backup.Close()
		_ = os.Remove(backupPath)
		return fmt.Errorf("cannot write SSH configuration backup: %w", err)
	}
	if err := backup.Sync(); err != nil {
		backup.Close()
		_ = os.Remove(backupPath)
		return fmt.Errorf("cannot sync SSH configuration backup: %w", err)
	}
	if err := backup.Close(); err != nil {
		_ = os.Remove(backupPath)
		return fmt.Errorf("cannot close SSH configuration backup: %w", err)
	}
	return nil
}

func setPasswordAuthentication(data []byte) ([]byte, bool, error) {
	lines := strings.Split(string(data), "\n")
	directiveIndex := -1
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		switch strings.ToLower(fields[0]) {
		case "include", "match":
			return nil, false, fmt.Errorf("SSH setting file with Include or Match directives is not supported")
		case "passwordauthentication":
			if directiveIndex >= 0 {
				return nil, false, fmt.Errorf("SSH configuration has multiple PasswordAuthentication directives")
			}
			directiveIndex = index
		}
	}
	if directiveIndex >= 0 {
		fields := strings.Fields(strings.TrimSpace(lines[directiveIndex]))
		if len(fields) == 2 && strings.EqualFold(fields[1], "no") {
			return data, false, nil
		}
		indent := lines[directiveIndex][:len(lines[directiveIndex])-len(strings.TrimLeft(lines[directiveIndex], " \t"))]
		lines[directiveIndex] = indent + "PasswordAuthentication no"
	} else {
		lines = append(lines, "PasswordAuthentication no")
	}
	return []byte(strings.Join(lines, "\n")), true, nil
}

func writeConfigAtomically(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".bricklayer-sshd-*")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer os.Remove(tempPath)
	if err := temp.Chmod(mode); err != nil {
		temp.Close()
		return err
	}
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	return os.Rename(tempPath, path)
}

type limitedOutput struct {
	bytes.Buffer
	limit int
}

func (output *limitedOutput) Write(data []byte) (int, error) {
	length := len(data)
	remaining := output.limit - output.Len()
	if remaining > 0 {
		if len(data) > remaining {
			data = data[:remaining]
		}
		_, _ = output.Buffer.Write(data)
	}
	return length, nil
}

func runSSHD(args ...string) (string, error) {
	path, err := exec.LookPath("sshd")
	if err != nil {
		return "", fmt.Errorf("sshd binary is unavailable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, path, args...)
	stdout := &limitedOutput{limit: 16 * 1024}
	stderr := &limitedOutput{limit: 16 * 1024}
	command.Stdout = stdout
	command.Stderr = stderr
	if err := command.Run(); err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("sshd command timed out")
		}
		return "", fmt.Errorf("%s", strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func hasPasswordAuthenticationDisabled(config string) bool {
	for _, line := range strings.Split(config, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && strings.EqualFold(fields[0], "passwordauthentication") {
			return strings.EqualFold(fields[1], "no")
		}
	}
	return false
}

func reloadSSHService() error {
	var lastErr error
	for _, command := range [][]string{
		{"systemctl", "reload", "sshd"},
		{"systemctl", "reload", "ssh"},
		{"service", "sshd", "reload"},
		{"service", "ssh", "reload"},
	} {
		path, err := exec.LookPath(command[0])
		if err != nil {
			lastErr = err
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		cmd := exec.CommandContext(ctx, path, command[1:]...)
		var output limitedOutput
		output.limit = 8 * 1024
		cmd.Stdout = &output
		cmd.Stderr = &output
		err = cmd.Run()
		cancel()
		if err == nil {
			return nil
		}
		lastErr = fmt.Errorf("%s: %s", strings.Join(command, " "), strings.TrimSpace(output.String()))
	}
	if lastErr == nil {
		return fmt.Errorf("no supported SSH service manager is available")
	}
	return fmt.Errorf("no supported SSH service could be reloaded: %w", lastErr)
}
