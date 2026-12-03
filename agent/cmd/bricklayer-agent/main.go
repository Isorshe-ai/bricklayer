package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

type Observation struct {
	Type  string      `json:"type"`
	Key   string      `json:"key"`
	Value interface{} `json:"value"`
}

func readTrim(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func collect() []Observation {
	hostname, _ := os.Hostname()
	machineID := readTrim("/etc/machine-id")
	kernel, _ := exec.Command("uname", "-r").Output()
	architecture, _ := exec.Command("uname", "-m").Output()
	cpuCount := runtime.NumCPU()
	osName, osVersion := "unknown", "unknown"
	for _, line := range strings.Split(readTrim("/etc/os-release"), "\n") {
		if strings.HasPrefix(line, "NAME=") {
			osName = strings.Trim(strings.TrimPrefix(line, "NAME="), "\"")
		}
		if strings.HasPrefix(line, "VERSION_ID=") {
			osVersion = strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), "\"")
		}
	}
	memoryKB := ""
	for _, line := range strings.Split(readTrim("/proc/meminfo"), "\n") {
		if strings.HasPrefix(line, "MemTotal:") {
			memoryKB = strings.TrimSpace(strings.TrimPrefix(line, "MemTotal:"))
			break
		}
	}
	return []Observation{
		{Type: "system", Key: "os", Value: map[string]string{"name": osName, "version": osVersion}},
		{Type: "system", Key: "hostname", Value: hostname},
		{Type: "system", Key: "machine_id", Value: machineID},
		{Type: "system", Key: "kernel", Value: strings.TrimSpace(string(kernel))},
		{Type: "system", Key: "architecture", Value: strings.TrimSpace(string(architecture))},
		{Type: "hardware", Key: "cpu_cores", Value: cpuCount},
		{Type: "hardware", Key: "memory", Value: memoryKB},
	}
}

func postJSON(client *http.Client, url, credential string, payload interface{}) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	if credential != "" {
		request.Header.Set("X-Agent-Credential", credential)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	return io.ReadAll(response.Body)
}

func loadOrEnroll(client *http.Client, controlPlane, enrollmentToken, credentialPath string) (string, error) {
	if credential, err := os.ReadFile(credentialPath); err == nil {
		credential = bytes.TrimSpace(credential)
		if len(credential) > 0 {
			return string(credential), nil
		}
	}
	if enrollmentToken == "" {
		return "", fmt.Errorf("enrollment token required")
	}
	hostname, _ := os.Hostname()
	payload := map[string]interface{}{
		"enrollment_token": enrollmentToken,
		"agent_version":    "0.1.0",
		"resource_identity": map[string]string{
			"machine_id": readTrim("/etc/machine-id"),
			"hostname":   hostname,
		},
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	response, err := client.Post(controlPlane+"/api/v1/agents/enroll", "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer response.Body.Close()
	if response.StatusCode >= 300 {
		return "", fmt.Errorf("enrollment HTTP %d", response.StatusCode)
	}
	var envelope struct {
		Data struct {
			Credential string `json:"credential"`
		} `json:"data"`
	}
	if err := json.NewDecoder(response.Body).Decode(&envelope); err != nil {
		return "", err
	}
	if envelope.Data.Credential == "" {
		return "", fmt.Errorf("enrollment response omitted credential")
	}
	if err := os.MkdirAll(strings.TrimSuffix(credentialPath, "/agent.credential"), 0700); err != nil {
		return "", err
	}
	if err := os.WriteFile(credentialPath, []byte(envelope.Data.Credential), 0600); err != nil {
		return "", err
	}
	return envelope.Data.Credential, nil
}

func main() {
	controlPlane := strings.TrimRight(os.Getenv("BRICKLAYER_CONTROL_PLANE"), "/")
	if controlPlane == "" {
		controlPlane = "http://localhost:8080"
	}
	enrollmentToken := os.Getenv("BRICKLAYER_ENROLLMENT_TOKEN")
	credentialPath := os.Getenv("BRICKLAYER_AGENT_CREDENTIAL")
	if credentialPath == "" {
		credentialPath = "/var/lib/bricklayer/agent.credential"
	}
	client := &http.Client{Timeout: 15 * time.Second}
	credential, err := loadOrEnroll(client, controlPlane, enrollmentToken, credentialPath)
	if err != nil {
		log.Fatal(err)
	}

	for {
		heartbeat := map[string]string{"agent_version": "0.1.0"}
		if _, err := postJSON(client, controlPlane+"/api/v1/agents/heartbeat", credential, heartbeat); err != nil {
			log.Printf("heartbeat failed: %v", err)
		} else {
			report := map[string]interface{}{
				"agent_version": "0.1.0",
				"observed_at":   time.Now().UTC(),
				"observations":  collect(),
			}
			if _, err := postJSON(client, controlPlane+"/api/v1/agents/observations", credential, report); err != nil {
				log.Printf("observation submission failed: %v", err)
			}
		}
		tasks, err := pollAgentTasks(client, controlPlane, credential)
		if err != nil {
			log.Printf("task poll failed: %v", err)
		} else {
			for _, task := range tasks {
				result := runAgentTask(task)
				if err := submitTaskResult(client, controlPlane, credential, task, result); err != nil {
					log.Printf("task result submission failed: %v", err)
				}
			}
		}
		time.Sleep(60 * time.Second)
	}
}
