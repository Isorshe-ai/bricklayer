package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

func (s *Store) enqueueRemediationTask(ctx context.Context, organisationID, userID, planID, key, correlationID string) (Execution, error) {
	if len(key) > 200 {
		return Execution{}, fmt.Errorf("idempotency key exceeds the 200 character limit")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return Execution{}, err
	}
	defer tx.Rollback(ctx)

	var existingID, existingPlanID, existingStatus, existingOutput, existingKey, existingAdapter string
	err = tx.QueryRow(ctx,
		`SELECT id::text,plan_id::text,status,idempotency_key,COALESCE(output_summary,''),adapter
		 FROM executions WHERE organisation_id=$1 AND idempotency_key=$2`,
		organisationID, key).Scan(&existingID, &existingPlanID, &existingStatus, &existingKey, &existingOutput, &existingAdapter)
	if err == nil {
		if existingPlanID != planID {
			return Execution{}, errIdempotencyKeyConflict
		}
		existing := Execution{
			ID:             existingID,
			PlanID:         existingPlanID,
			Status:         existingStatus,
			Adapter:        existingAdapter,
			IdempotencyKey: existingKey,
			Output:         existingOutput,
		}
		if err := tx.Commit(ctx); err != nil {
			return Execution{}, err
		}
		return existing, nil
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
		planID, organisationID).Scan(&plan.ID, &plan.FindingID, &plan.ResourceID, &plan.Adapter,
		&plan.ActionType, &plan.Version, &parametersJSON, &expectedJSON, &plan.Status,
		&plan.ExpiresAt, &creatorID, &storedPlanHash)
	if err != nil {
		return Execution{}, err
	}
	if plan.Status != "approved" || !plan.ExpiresAt.After(time.Now().UTC()) {
		return Execution{}, errApprovalRequired
	}
	if err := json.Unmarshal(parametersJSON, &plan.Parameters); err != nil {
		return Execution{}, err
	}
	if err := json.Unmarshal(expectedJSON, &plan.ExpectedOutcome); err != nil {
		return Execution{}, err
	}
	if remediationPlanHash(plan) != storedPlanHash {
		return Execution{}, fmt.Errorf("approved remediation plan changed after approval")
	}
	if err := validateRemediationPlan(plan); err != nil {
		return Execution{}, err
	}
	if plan.Adapter != "native" {
		return Execution{}, errAdapterUnavailable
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

	var resourceID string
	err = tx.QueryRow(ctx,
		`SELECT id::text FROM resources WHERE id=$1 AND organisation_id=$2 FOR UPDATE`,
		plan.ResourceID, organisationID).Scan(&resourceID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Execution{}, errApprovalRequired
	}
	if err != nil {
		return Execution{}, err
	}
	var agentID string
	err = tx.QueryRow(ctx,
		`SELECT id::text FROM agents
		 WHERE organisation_id=$1 AND resource_id=$2 AND revoked_at IS NULL
		   AND last_seen_at>NOW()-INTERVAL '5 minutes'
		 ORDER BY last_seen_at DESC LIMIT 1`,
		organisationID, plan.ResourceID).Scan(&agentID)
	if errors.Is(err, pgx.ErrNoRows) {
		return Execution{}, errAgentUnavailable
	}
	if err != nil {
		return Execution{}, err
	}
	var pending int
	err = tx.QueryRow(ctx,
		`SELECT count(*) FROM agent_tasks
		 WHERE organisation_id=$1 AND resource_id=$2 AND status IN ('queued','leased') AND expires_at>NOW()`,
		organisationID, plan.ResourceID).Scan(&pending)
	if err != nil {
		return Execution{}, err
	}
	if pending > 0 {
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

	now := time.Now().UTC()
	execution := Execution{
		ID:             id("exec"),
		PlanID:         planID,
		Status:         "queued",
		Adapter:        "native",
		IdempotencyKey: key,
		StartedAt:      now,
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO executions (id,organisation_id,plan_id,status,idempotency_key,started_at,adapter,actor_id,correlation_id)
		 VALUES ($1,$2,$3,'queued',$4,$5,'native',$6,$7)`,
		execution.ID, organisationID, planID, key, now, userID, correlationID)
	if err != nil {
		return Execution{}, err
	}
	taskExpiry := now.Add(5 * time.Minute)
	if plan.ExpiresAt.Before(taskExpiry) {
		taskExpiry = plan.ExpiresAt
	}
	taskPayload, err := json.Marshal(map[string]interface{}{
		"action_type":      plan.ActionType,
		"parameters":       plan.Parameters,
		"expected_outcome": plan.ExpectedOutcome,
	})
	if err != nil {
		return Execution{}, err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO agent_tasks (organisation_id,agent_id,resource_id,execution_id,task_type,payload,expires_at)
		 VALUES ($1,$2,$3,$4,'execute_approved_action',$5,$6)`,
		organisationID, agentID, plan.ResourceID, execution.ID, taskPayload, taskExpiry)
	if err != nil {
		return Execution{}, err
	}
	_, err = tx.Exec(ctx,
		`UPDATE remediation_plans SET status='queued',updated_at=$1
		 WHERE id=$2 AND organisation_id=$3`,
		now, planID, organisationID)
	if err != nil {
		return Execution{}, err
	}
	_, err = tx.Exec(ctx,
		`INSERT INTO audit_events (organisation_id,actor_type,actor_id,action,target_type,target_id,correlation_id,metadata)
		 VALUES ($1,'user',$2,'remediation.queued','execution',$3,$4,$5)`,
		organisationID, userID, execution.ID, correlationID,
		[]byte(`{"status":"queued","adapter":"native"}`))
	if err != nil {
		return Execution{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Execution{}, err
	}
	s.mu.Lock()
	s.executions[execution.ID] = execution
	s.mu.Unlock()
	return execution, nil
}
