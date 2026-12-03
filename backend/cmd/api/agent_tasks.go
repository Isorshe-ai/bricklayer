package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type AgentTask struct {
	ID              string                 `json:"id"`
	Type            string                 `json:"task_type"`
	ExecutionID     string                 `json:"execution_id"`
	ExpiresAt       time.Time              `json:"expires_at"`
	ActionType      string                 `json:"action_type"`
	Parameters      map[string]interface{} `json:"parameters"`
	ExpectedOutcome map[string]interface{} `json:"expected_outcome"`
}

type AgentTaskResult struct {
	Status        string            `json:"status"`
	Output        string            `json:"output"`
	ObservedState map[string]string `json:"observed_state"`
}

var errTaskExpired = errors.New("agent task has expired")
var errTaskNotLeased = errors.New("task has not been leased")
var errUnsupportedTaskAction = errors.New("unsupported task action")
var errIdempotencyKeyConflict = errors.New("idempotency key is already used by another plan")
var errResourceBusy = errors.New("resource already has a pending remediation task")
var errApprovalRequired = errors.New("a current approval is required")
var errAgentUnavailable = errors.New("no recently active agent is enrolled for this resource")
var errAdapterUnavailable = errors.New("remediation adapter is unavailable")

func isAgentTaskVerified(actionType string, expected map[string]interface{}, result AgentTaskResult) bool {
	return actionType == "ssh.disable_password_authentication" &&
		fmtString(expected["setting"]) == "PasswordAuthentication" &&
		fmtString(expected["value"]) == "no" &&
		result.Status == "succeeded" &&
		result.ObservedState["PasswordAuthentication"] == "no"
}

func (s *Store) claimAgentTask(ctx context.Context, organisationID, agentID, resourceID string) (*AgentTask, error) {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)

	expired, err := tx.Query(ctx,
		`UPDATE agent_tasks
		 SET status='expired',updated_at=NOW(),completed_at=NOW()
		 WHERE organisation_id=$1 AND agent_id=$2 AND status IN ('queued','leased') AND expires_at<=NOW()
		 RETURNING execution_id::text`,
		organisationID, agentID)
	if err != nil {
		return nil, err
	}
	var expiredExecutionIDs []string
	for expired.Next() {
		var executionID string
		if err := expired.Scan(&executionID); err != nil {
			expired.Close()
			return nil, err
		}
		expiredExecutionIDs = append(expiredExecutionIDs, executionID)
	}
	if err := expired.Err(); err != nil {
		expired.Close()
		return nil, err
	}
	expired.Close()
	for _, executionID := range expiredExecutionIDs {
		_, err = tx.Exec(ctx,
			`UPDATE executions SET status='failed',completed_at=NOW(),
			 error_summary='Agent task expired before completion'
			 WHERE id=$1 AND organisation_id=$2 AND status='queued'`,
			executionID, organisationID)
		if err != nil {
			return nil, err
		}
		_, err = tx.Exec(ctx,
			`UPDATE remediation_plans SET status='failed',updated_at=NOW()
			 WHERE id=(SELECT plan_id FROM executions WHERE id=$1 AND organisation_id=$2)`,
			executionID, organisationID)
		if err != nil {
			return nil, err
		}
	}

	var task AgentTask
	var payload []byte
	err = tx.QueryRow(ctx,
		`SELECT id::text,execution_id::text,task_type,payload,expires_at
		 FROM agent_tasks
		 WHERE organisation_id=$1 AND agent_id=$2 AND resource_id=$3
		   AND expires_at>NOW()
		   AND (status='queued' OR (status='leased' AND lease_expires_at<=NOW()))
		 ORDER BY created_at
		 LIMIT 1
		 FOR UPDATE SKIP LOCKED`,
		organisationID, agentID, resourceID).Scan(&task.ID, &task.ExecutionID, &task.Type, &payload, &task.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		if err := tx.Commit(ctx); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var body struct {
		ActionType      string                 `json:"action_type"`
		Parameters      map[string]interface{} `json:"parameters"`
		ExpectedOutcome map[string]interface{} `json:"expected_outcome"`
	}
	if err := json.Unmarshal(payload, &body); err != nil {
		return nil, fmt.Errorf("decode task payload: %w", err)
	}
	task.ActionType = body.ActionType
	task.Parameters = body.Parameters
	task.ExpectedOutcome = body.ExpectedOutcome
	_, err = tx.Exec(ctx,
		`UPDATE agent_tasks
		 SET status='leased',lease_expires_at=LEAST(expires_at,NOW()+INTERVAL '2 minutes'),
		     attempts=attempts+1,updated_at=NOW()
		 WHERE id=$1`,
		task.ID)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return &task, nil
}

func (s *Store) completeAgentTask(ctx context.Context, organisationID, agentID, resourceID, taskID string, result AgentTaskResult) (Execution, error) {
	if result.Status != "succeeded" && result.Status != "failed" {
		return Execution{}, fmt.Errorf("task result status must be succeeded or failed")
	}
	if len(result.Output) > 8192 {
		return Execution{}, fmt.Errorf("task output exceeds the 8 KiB limit")
	}

	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Execution{}, err
	}
	defer tx.Rollback(ctx)

	var executionID, taskStatus string
	var expiresAt time.Time
	err = tx.QueryRow(ctx,
		`SELECT execution_id::text,status,expires_at
		 FROM agent_tasks
		 WHERE id=$1 AND organisation_id=$2 AND agent_id=$3 AND resource_id=$4
		 FOR UPDATE`,
		taskID, organisationID, agentID, resourceID).Scan(&executionID, &taskStatus, &expiresAt)
	if err != nil {
		return Execution{}, err
	}

	var execution Execution
	var priorOutput string
	err = tx.QueryRow(ctx,
		`SELECT id::text,plan_id::text,status,idempotency_key,started_at,completed_at,COALESCE(output_summary,'')
		 FROM executions WHERE id=$1 AND organisation_id=$2`,
		executionID, organisationID).Scan(&execution.ID, &execution.PlanID, &execution.Status,
		&execution.IdempotencyKey, &execution.StartedAt, &execution.CompletedAt, &priorOutput)
	if err != nil {
		return Execution{}, err
	}
	execution.Output = priorOutput
	if taskStatus == "completed" || taskStatus == "failed" || taskStatus == "expired" {
		if err := tx.Commit(ctx); err != nil {
			return Execution{}, err
		}
		return execution, nil
	}
	if taskStatus != "leased" {
		return Execution{}, errTaskNotLeased
	}
	if !expiresAt.After(time.Now().UTC()) {
		_, err = tx.Exec(ctx,
			`UPDATE agent_tasks SET status='expired',updated_at=NOW(),completed_at=NOW() WHERE id=$1`,
			taskID)
		if err != nil {
			return Execution{}, err
		}
		_, err = tx.Exec(ctx,
			`UPDATE executions SET status='failed',completed_at=NOW(),
			 error_summary='Agent task expired before completion'
			 WHERE id=$1 AND organisation_id=$2`,
			executionID, organisationID)
		if err != nil {
			return Execution{}, err
		}
		_, err = tx.Exec(ctx,
			`UPDATE remediation_plans SET status='failed',updated_at=NOW()
			 WHERE id=$1 AND organisation_id=$2`,
			execution.PlanID, organisationID)
		if err != nil {
			return Execution{}, err
		}
		if err := tx.Commit(ctx); err != nil {
			return Execution{}, err
		}
		return Execution{}, errTaskExpired
	}

	var taskPayload []byte
	err = tx.QueryRow(ctx, `SELECT payload FROM agent_tasks WHERE id=$1`, taskID).Scan(&taskPayload)
	if err != nil {
		return Execution{}, err
	}
	var payload struct {
		ActionType      string                 `json:"action_type"`
		ExpectedOutcome map[string]interface{} `json:"expected_outcome"`
	}
	if err := json.Unmarshal(taskPayload, &payload); err != nil {
		return Execution{}, err
	}
	if payload.ActionType != "ssh.disable_password_authentication" {
		return Execution{}, errUnsupportedTaskAction
	}

	observed := map[string]interface{}{}
	observedValue, hasObservation := result.ObservedState["PasswordAuthentication"]
	if hasObservation && len(observedValue) <= 64 {
		observed["PasswordAuthentication"] = observedValue
	} else {
		hasObservation = false
	}
	expected := map[string]interface{}{"PasswordAuthentication": "no"}
	verified := hasObservation && isAgentTaskVerified(payload.ActionType, payload.ExpectedOutcome, result)
	execution.Status = "failed"
	verificationStatus := "inconclusive"
	taskStatus = "failed"
	if result.Status == "succeeded" {
		execution.Status = "verification_failed"
		verificationStatus = "failed"
		taskStatus = "completed"
	}
	if verified {
		execution.Status = "verified"
		verificationStatus = "passed"
		taskStatus = "completed"
	}
	execution.Output = strings.TrimSpace(result.Output)
	if execution.Output == "" {
		execution.Output = "Agent returned no diagnostic output."
	}
	completed := time.Now().UTC()
	execution.CompletedAt = &completed

	if hasObservation {
		valueJSON, _ := json.Marshal(observedValue)
		_, err = tx.Exec(ctx,
			`INSERT INTO observations (organisation_id,resource_id,observation_type,observation_key,value,source,observed_at)
			 VALUES ($1,$2,'security','PasswordAuthentication',$3,'agent',$4)`,
			organisationID, resourceID, valueJSON, completed)
		if err != nil {
			return Execution{}, err
		}
	}
	resultJSON, err := json.Marshal(result)
	if err != nil {
		return Execution{}, err
	}
	_, err = tx.Exec(ctx,
		`UPDATE agent_tasks SET status=$1,result=$2,updated_at=$3,completed_at=$3 WHERE id=$4`,
		taskStatus, resultJSON, completed, taskID)
	if err != nil {
		return Execution{}, err
	}
	errorSummary := ""
	if !verified {
		errorSummary = execution.Output
	}
	_, err = tx.Exec(ctx,
		`UPDATE executions SET status=$1,completed_at=$2,output_summary=$3,error_summary=$4
		 WHERE id=$5 AND organisation_id=$6`,
		execution.Status, completed, execution.Output, errorSummary, execution.ID, organisationID)
	if err != nil {
		return Execution{}, err
	}
	_, err = tx.Exec(ctx,
		`UPDATE remediation_plans SET status=$1,updated_at=$2
		 WHERE id=$3 AND organisation_id=$4`,
		execution.Status, completed, execution.PlanID, organisationID)
	if err != nil {
		return Execution{}, err
	}
	if verified {
		_, err = tx.Exec(ctx,
			`UPDATE findings SET status='resolved',resolution_time=$1
			 WHERE id=(SELECT finding_id FROM remediation_plans WHERE id=$2 AND organisation_id=$3)
			   AND organisation_id=$3`,
			completed, execution.PlanID, organisationID)
		if err != nil {
			return Execution{}, err
		}
	}
	expectedJSON, _ := json.Marshal(expected)
	observedJSON, _ := json.Marshal(observed)
	evidenceJSON, _ := json.Marshal(map[string]string{
		"agent_id": agentID,
		"task_id":  taskID,
		"action":   payload.ActionType,
	})
	_, err = tx.Exec(ctx,
		`INSERT INTO verifications (execution_id,organisation_id,status,observed_state,expected_state,evidence,verified_at)
		 VALUES ($1,$2,$3,$4,$5,$6,$7)`,
		execution.ID, organisationID, verificationStatus, observedJSON, expectedJSON, evidenceJSON, completed)
	if err != nil {
		return Execution{}, err
	}
	metadata, _ := json.Marshal(map[string]string{"status": execution.Status, "verification": verificationStatus})
	_, err = tx.Exec(ctx,
		`INSERT INTO audit_events (organisation_id,actor_type,actor_id,action,target_type,target_id,correlation_id,metadata)
		 VALUES ($1,'agent',$2,$3,'execution',$4,$5,$6)`,
		organisationID, agentID, "remediation."+execution.Status, execution.ID, execution.ID, metadata)
	if err != nil {
		return Execution{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Execution{}, err
	}
	return execution, nil
}
