package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolveAnsiblePlaybookRestrictsPathsToRegistry(t *testing.T) {
	root := t.TempDir()
	playbook := filepath.Join(root, "safe.yml")
	if err := os.WriteFile(playbook, []byte("- hosts: all\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	resolved, hash, err := resolveAnsiblePlaybook(root, playbook)
	if err != nil {
		t.Fatalf("registered playbook should resolve: %v", err)
	}
	if resolved != playbook || len(hash) != 64 {
		t.Fatalf("unexpected resolved playbook: %q, digest length %d", resolved, len(hash))
	}
	outside := filepath.Join(root, "..", "outside.yml")
	if err := os.WriteFile(outside, []byte("- hosts: all\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveAnsiblePlaybook(root, outside); err == nil {
		t.Fatal("playbook outside the registry should be rejected")
	}
	symlink := filepath.Join(root, "linked.yml")
	if err := os.Symlink(outside, symlink); err != nil {
		t.Fatal(err)
	}
	if _, _, err := resolveAnsiblePlaybook(root, symlink); err == nil {
		t.Fatal("symlinks escaping the registry should be rejected")
	}
	if _, _, err := resolveAnsiblePlaybook(root, filepath.Join(root, "missing.txt")); err == nil {
		t.Fatal("missing or unsupported playbooks should be rejected")
	}
	if _, _, _, _, err := resolveAnsibleAdapterPlaybooks(root, playbook, playbook); err == nil {
		t.Fatal("an adapter must use different remediation and verification files")
	}
}

func TestBoundedAnsibleOutputCapsCapturedBytes(t *testing.T) {
	output := &boundedAnsibleOutput{}
	value := bytes.Repeat([]byte("x"), maxAnsibleOutputSize+1)
	if written, err := output.Write(value); err != nil || written != len(value) {
		t.Fatalf("output writer returned %d, %v", written, err)
	}
	if output.data.Len() != maxAnsibleOutputSize || !strings.Contains(output.summary(), "truncated") {
		t.Fatalf("captured Ansible output was not bounded: %q", output.summary())
	}
}

func TestValidateAnsibleTargetRejectsArgumentAndPathInjection(t *testing.T) {
	for _, target := range []string{"192.0.2.10", "server-01.example.test"} {
		if err := validateAnsibleTarget(target); err != nil {
			t.Errorf("valid target %q rejected: %v", target, err)
		}
	}
	for _, target := range []string{"-i", "host,all", "host/path", "2001:db8::1", ""} {
		if err := validateAnsibleTarget(target); err == nil {
			t.Errorf("invalid target %q accepted", target)
		}
	}
}

func TestAnsiblePlanRequiresRegisteredPlaybookSnapshotAndVerifier(t *testing.T) {
	plan := Plan{
		Adapter:         "ansible",
		ActionType:      "ansible.playbook",
		Parameters:      map[string]interface{}{"playbook": "/tmp/untrusted.yml"},
		ExpectedOutcome: map[string]interface{}{"value": "no"},
	}
	if err := validateRemediationPlan(plan); err == nil {
		t.Fatal("unregistered playbook paths should not validate")
	}
	plan.Parameters = map[string]interface{}{
		"adapter_id":                   "adapter-id",
		"playbook_path":                "/opt/bricklayer/playbooks/remediate.yml",
		"playbook_sha256":              strings.Repeat("a", 64),
		"verification_playbook_path":   "/opt/bricklayer/playbooks/verify.yml",
		"verification_playbook_sha256": strings.Repeat("b", 64),
		"runtime_path":                 "/usr/bin/ansible-playbook",
		"timeout_seconds":              300,
	}
	if err := validateRemediationPlan(plan); err != nil {
		t.Fatalf("registered playbook with a verifier should validate: %v", err)
	}
	plan.Parameters["verification_playbook_path"] = ""
	if err := validateRemediationPlan(plan); err == nil {
		t.Fatal("a separate verification playbook is required")
	}
}

func TestRunAnsiblePlaybooksRecordsVerificationFailureWithoutRawOutput(t *testing.T) {
	root := t.TempDir()
	runtime := filepath.Join(root, "ansible-playbook")
	script := "#!/bin/sh\ncase \"$*\" in *verify.yml*) echo verification-secret-output; exit 1;; esac\necho remediation-output\nexit 0\n"
	if err := os.WriteFile(runtime, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	remediation := filepath.Join(root, "remediate.yml")
	verification := filepath.Join(root, "verify.yml")
	for _, path := range []string{remediation, verification} {
		if err := os.WriteFile(path, []byte("- hosts: all\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	status, output, verificationStatus, err := runAnsiblePlaybooks(
		context.Background(), runtime, remediation, verification, "192.0.2.10",
		map[string]interface{}{"value": "no"}, time.Second,
	)
	if err == nil || status != "verification_failed" || verificationStatus != "failed" {
		t.Fatalf("expected verification failure, got status %q verification %q error %v", status, verificationStatus, err)
	}
	if strings.Contains(output, "verification-secret-output") || !strings.Contains(output, "verification playbook failed") {
		t.Fatalf("output summary should be diagnostic but omit raw Ansible output: %q", output)
	}
}

func TestRunAnsiblePlaybooksEnforcesTimeout(t *testing.T) {
	root := t.TempDir()
	runtime := filepath.Join(root, "ansible-playbook")
	if err := os.WriteFile(runtime, []byte("#!/bin/sh\nexec sleep 2\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	playbook := filepath.Join(root, "remediate.yml")
	if err := os.WriteFile(playbook, []byte("- hosts: all\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	status, _, verificationStatus, err := runAnsiblePlaybooks(
		context.Background(), runtime, playbook, playbook, "192.0.2.10",
		map[string]interface{}{"value": "no"}, 50*time.Millisecond,
	)
	if err == nil || status != "failed" || verificationStatus != "inconclusive" ||
		!strings.Contains(err.Error(), "timed out") {
		t.Fatalf("expected timed-out remediation, got status %q verification %q error %v", status, verificationStatus, err)
	}
}
