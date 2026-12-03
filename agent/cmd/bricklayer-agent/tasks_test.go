package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSetPasswordAuthentication(t *testing.T) {
	input := []byte("# managed by distro\nPort 22\nPasswordAuthentication yes\n")
	output, changed, err := setPasswordAuthentication(input)
	if err != nil {
		t.Fatal(err)
	}
	if !changed || !strings.Contains(string(output), "PasswordAuthentication no") {
		t.Fatalf("expected the setting to change to no, got %q", output)
	}
	output, changed, err = setPasswordAuthentication(output)
	if err != nil {
		t.Fatal(err)
	}
	if changed || !strings.Contains(string(output), "PasswordAuthentication no") {
		t.Fatal("setting no should be idempotent")
	}
}

func TestSetPasswordAuthenticationRejectsComplexConfigurations(t *testing.T) {
	for _, input := range []string{
		"Include /etc/ssh/sshd_config.d/*.conf\n",
		"Match User deploy\nPasswordAuthentication yes\n",
		"PasswordAuthentication yes\nPasswordAuthentication no\n",
	} {
		if _, _, err := setPasswordAuthentication([]byte(input)); err == nil {
			t.Errorf("expected unsupported configuration to be rejected: %q", input)
		}
	}
}

func TestSSHConfigTargetUsesStandardDropInInclude(t *testing.T) {
	dir := t.TempDir()
	dropInDir := filepath.Join(dir, "sshd_config.d")
	if err := os.Mkdir(dropInDir, 0755); err != nil {
		t.Fatal(err)
	}
	mainPath := filepath.Join(dir, "sshd_config")
	include := filepath.Join(dropInDir, "*.conf")
	target, err := sshConfigTarget(mainPath, []byte("Include "+include+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if target != filepath.Join(dropInDir, "00-bricklayer.conf") {
		t.Fatalf("unexpected drop-in target: %s", target)
	}

	if err := os.WriteFile(filepath.Join(dropInDir, "50-custom.conf"), []byte("Match User deploy\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := sshConfigTarget(mainPath, []byte("Include "+include+"\n")); err == nil {
		t.Fatal("drop-ins with Match directives must be rejected")
	}
}

func TestSSHConfigTargetRejectsUnsupportedIncludesAndMatches(t *testing.T) {
	mainPath := filepath.Join(t.TempDir(), "sshd_config")
	for _, config := range []string{
		"Include /etc/ssh/custom.conf\n",
		"Match User deploy\nPasswordAuthentication yes\n",
	} {
		if _, err := sshConfigTarget(mainPath, []byte(config)); err == nil {
			t.Errorf("expected unsupported SSH configuration to be rejected: %q", config)
		}
	}
}

func TestRunAgentTaskRejectsExpiredAndUnknownTasks(t *testing.T) {
	expired := AgentTask{
		ID:          "task",
		ExecutionID: "execution",
		Type:        "execute_approved_action",
		ExpiresAt:   time.Now().Add(-time.Minute),
	}
	if result := runAgentTask(expired); result.Status != "failed" {
		t.Fatal("expired tasks must not execute")
	}
	unknown := AgentTask{
		ID:          "task",
		ExecutionID: "execution",
		Type:        "run_command",
		ExpiresAt:   time.Now().Add(time.Minute),
	}
	if result := runAgentTask(unknown); result.Status != "failed" {
		t.Fatal("unknown task types must not execute")
	}
}
