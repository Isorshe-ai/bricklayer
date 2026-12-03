package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type baseline struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Description  string            `json:"description"`
	ResourceType string            `json:"resource_type"`
	Environment  string            `json:"environment_id,omitempty"`
	State        map[string]string `json:"state"`
	Status       string            `json:"status"`
	CreatedAt    time.Time         `json:"created_at"`
}

type baselinePayload struct {
	Name          string            `json:"name"`
	Description   string            `json:"description"`
	ResourceType  string            `json:"resource_type"`
	EnvironmentID string            `json:"environment_id"`
	State         map[string]string `json:"state"`
}

type policyRule struct {
	ID                  string
	VersionID           string
	Name                string
	Description         string
	Category            string
	Severity            string
	RemediationGuidance string
	ObservationKey      string
	DeduplicationKey    string
	Expected            interface{}
}

type policyDefinition struct {
	ObservationKey string          `json:"observation_key"`
	Operator       string          `json:"operator"`
	Expected       json.RawMessage `json:"expected"`
	ResourceTypes  []string        `json:"resource_types"`
}

type evaluationOutcome struct {
	Compliant *bool
	FindingID string
	PolicyID  string
}

type evaluatedFinding struct {
	Finding Finding
	Created bool
}

func validObservationKey(key string) bool {
	if key == "" || len(key) > 128 {
		return false
	}
	for _, char := range key {
		if (char < 'a' || char > 'z') &&
			(char < 'A' || char > 'Z') &&
			(char < '0' || char > '9') &&
			char != '_' && char != '-' && char != '.' {
			return false
		}
	}
	return true
}

func validUUID(value string) bool {
	if len(value) != 36 {
		return false
	}
	for index := 0; index < len(value); index++ {
		if index == 8 || index == 13 || index == 18 || index == 23 {
			if value[index] != '-' {
				return false
			}
			continue
		}
		char := value[index]
		if (char < '0' || char > '9') && (char < 'a' || char > 'f') && (char < 'A' || char > 'F') {
			return false
		}
	}
	return true
}

func validateBaselinePayload(payload *baselinePayload) error {
	payload.Name = strings.TrimSpace(payload.Name)
	payload.Description = strings.TrimSpace(payload.Description)
	payload.ResourceType = strings.TrimSpace(payload.ResourceType)
	payload.EnvironmentID = strings.TrimSpace(payload.EnvironmentID)
	if payload.ResourceType == "" {
		payload.ResourceType = "linux_server"
	}
	if payload.Name == "" || len(payload.Name) > 128 {
		return errors.New("baseline name is required and must be at most 128 characters")
	}
	if len(payload.Description) > 1024 {
		return errors.New("baseline description must be at most 1024 characters")
	}
	if payload.ResourceType != "linux_server" {
		return errors.New("only linux_server baselines are currently supported")
	}
	if payload.EnvironmentID != "" && !validUUID(payload.EnvironmentID) {
		return errors.New("baseline environment_id must be a UUID")
	}
	if len(payload.State) == 0 || len(payload.State) > 64 {
		return errors.New("baseline state must contain between 1 and 64 settings")
	}
	for key, value := range payload.State {
		if !validObservationKey(key) || len(value) > 256 {
			return fmt.Errorf("baseline setting %q has an invalid key or value", key)
		}
	}
	return nil
}

func parsePolicyRule(
	id, versionID, name, description, category, severity, remediation string,
	definitionJSON []byte,
) (policyRule, error) {
	var definition policyDefinition
	if err := json.Unmarshal(definitionJSON, &definition); err != nil {
		return policyRule{}, errors.New("policy definition is not valid JSON")
	}
	if !validObservationKey(definition.ObservationKey) {
		return policyRule{}, errors.New("policy definition has an invalid observation key")
	}
	if definition.Operator != "equals" {
		return policyRule{}, fmt.Errorf("policy operator %q is not supported", definition.Operator)
	}
	if len(definition.Expected) == 0 {
		return policyRule{}, errors.New("policy definition is missing its expected value")
	}
	var expected interface{}
	if err := json.Unmarshal(definition.Expected, &expected); err != nil {
		return policyRule{}, errors.New("policy expected value is not valid JSON")
	}
	switch expected.(type) {
	case string, float64, bool:
	default:
		return policyRule{}, errors.New("policy expected value must be a string, number, or boolean")
	}
	for _, resourceType := range definition.ResourceTypes {
		if resourceType != "linux_server" {
			return policyRule{}, fmt.Errorf("policy resource type %q is not supported", resourceType)
		}
	}
	deduplicationKey := "policy:" + id + ":" + definition.ObservationKey
	switch id {
	case "00000000-0000-0000-0000-000000000101":
		deduplicationKey = "ssh.password-authentication"
	case "00000000-0000-0000-0000-000000000102":
		deduplicationKey = "ssh.permit-root-login"
	}
	return policyRule{
		ID: id, VersionID: versionID, Name: name, Description: description,
		Category: category, Severity: severity, RemediationGuidance: remediation,
		ObservationKey: definition.ObservationKey, DeduplicationKey: deduplicationKey,
		Expected: expected,
	}, nil
}

func (s *Store) handleBaselines(w http.ResponseWriter, r *http.Request) {
	user, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	switch r.Method {
	case http.MethodGet:
		rows, err := s.db.Query(r.Context(),
			`SELECT id::text,name,description,resource_type,COALESCE(environment_id::text,''),
			        state,status,created_at
			 FROM baselines WHERE organisation_id=$1 ORDER BY name`,
			user.OrganisationID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to list baselines.", nil)
			return
		}
		defer rows.Close()
		out := make([]baseline, 0)
		for rows.Next() {
			var item baseline
			var state []byte
			if err := rows.Scan(&item.ID, &item.Name, &item.Description, &item.ResourceType,
				&item.Environment, &state, &item.Status, &item.CreatedAt); err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to read baselines.", nil)
				return
			}
			if err := json.Unmarshal(state, &item.State); err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "A stored baseline has invalid state.", nil)
				return
			}
			out = append(out, item)
		}
		if err := rows.Err(); err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to read baselines.", nil)
			return
		}
		writeJSON(w, r, http.StatusOK, out)
	case http.MethodPost:
		if user.Role != "owner" && user.Role != "administrator" && user.Role != "operator" && user.Role != "admin" {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Operator role or higher is required to create a baseline.", nil)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		var payload baselinePayload
		if !decode(w, r, &payload) {
			return
		}
		if err := validateBaselinePayload(&payload); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_BASELINE", err.Error(), nil)
			return
		}
		if payload.EnvironmentID != "" {
			var environmentCount int
			if err := s.db.QueryRow(r.Context(),
				`SELECT count(*) FROM environments WHERE id=$1 AND organisation_id=$2`,
				payload.EnvironmentID, user.OrganisationID).Scan(&environmentCount); err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to validate the baseline environment.", nil)
				return
			}
			if environmentCount != 1 {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Environment does not belong to your organisation.", nil)
				return
			}
		}
		state, err := json.Marshal(payload.State)
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_BASELINE", "Baseline state could not be encoded.", nil)
			return
		}
		var item baseline
		err = s.db.QueryRow(r.Context(),
			`INSERT INTO baselines (organisation_id,environment_id,name,description,resource_type,state,status)
			 VALUES ($1,NULLIF($2,'')::uuid,$3,$4,$5,$6,'active')
			 RETURNING id::text,name,description,resource_type,COALESCE(environment_id::text,''),state,status,created_at`,
			user.OrganisationID, payload.EnvironmentID, payload.Name, payload.Description,
			payload.ResourceType, state).Scan(
			&item.ID, &item.Name, &item.Description, &item.ResourceType, &item.Environment,
			&state, &item.Status, &item.CreatedAt)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to create baseline.", nil)
			return
		}
		item.State = payload.State
		s.auditEvent(user.Email, "baseline.created", "baseline", item.ID, requestID(r), map[string]interface{}{
			"name": item.Name, "environment_id": item.Environment, "settings": len(item.State),
		})
		writeJSON(w, r, http.StatusCreated, item)
	default:
		writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
	}
}

func (s *Store) handlePolicyEvaluation(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
		return
	}
	user, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	var payload struct {
		ResourceID string `json:"resource_id"`
		PolicyID   string `json:"policy_id"`
	}
	if !decode(w, r, &payload) {
		return
	}
	payload.ResourceID = strings.TrimSpace(payload.ResourceID)
	payload.PolicyID = strings.TrimSpace(payload.PolicyID)
	if payload.ResourceID == "" {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "resource_id is required.", nil)
		return
	}
	ctx := r.Context()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to start policy evaluation.", nil)
		return
	}
	defer tx.Rollback(ctx)

	var resourceOrganisation, environmentID string
	if err := tx.QueryRow(ctx,
		`SELECT organisation_id::text,environment_id::text FROM resources WHERE id=$1`,
		payload.ResourceID).Scan(&resourceOrganisation, &environmentID); err != nil ||
		resourceOrganisation != user.OrganisationID {
		writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Resource does not belong to your organisation.", nil)
		return
	}

	rules, err := loadPolicyRules(ctx, tx, user.OrganisationID, payload.PolicyID)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "POLICY_CONFIGURATION_ERROR", "Unable to load valid policy definitions.", nil)
		return
	}
	if payload.PolicyID != "" && len(rules) == 0 {
		writeError(w, r, http.StatusNotFound, "POLICY_NOT_FOUND", "Enabled policy was not found in your organisation.", nil)
		return
	}
	baselines, err := loadApplicableBaselines(ctx, tx, user.OrganisationID, environmentID, payload.PolicyID == "")
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to load applicable baselines.", nil)
		return
	}

	now := time.Now().UTC()
	results := make([]map[string]interface{}, 0, len(rules))
	outcomes := make(map[string]evaluationOutcome)
	updatedFindings := make([]evaluatedFinding, 0)
	resolvedFindingIDs := make([]string, 0)
	createdFindings := make([]Finding, 0)
	for _, rule := range rules {
		observed, found, err := latestObservedValue(ctx, tx, user.OrganisationID, payload.ResourceID, rule.ObservationKey)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to load resource observations.", nil)
			return
		}
		expectedKey := evaluationRequirementKey(rule.ObservationKey, rule.Expected)
		if !found {
			result := map[string]interface{}{
				"kind": "policy", "policy_id": rule.ID, "setting": rule.ObservationKey,
				"compliant": nil, "status": "inconclusive",
			}
			results = append(results, result)
			outcomes[expectedKey] = evaluationOutcome{PolicyID: rule.ID}
			continue
		}
		compliant := reflect.DeepEqual(observed, rule.Expected)
		evidence := map[string]interface{}{
			"kind": "policy", "policy_id": rule.ID, "setting": rule.ObservationKey,
			"observed": observed, "expected": rule.Expected,
		}
		var findingID string
		if compliant {
			ids, err := resolveEvaluationFindings(ctx, tx, user.OrganisationID, payload.ResourceID, rule.DeduplicationKey, now)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to resolve policy findings.", nil)
				return
			}
			resolvedFindingIDs = append(resolvedFindingIDs, ids...)
		} else {
			finding, created, err := upsertEvaluationFinding(ctx, tx, user.OrganisationID, payload.ResourceID,
				rule.VersionID, rule.DeduplicationKey, rule.Name, rule.Description, rule.Severity,
				rule.Category, evidence, now)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to persist policy findings.", nil)
				return
			}
			findingID = finding.ID
			updatedFindings = append(updatedFindings, evaluatedFinding{Finding: finding, Created: created})
			if created {
				createdFindings = append(createdFindings, finding)
			}
		}
		compliantValue := compliant
		status := "finding"
		if compliant {
			status = "compliant"
		}
		result := map[string]interface{}{
			"kind": "policy", "policy_id": rule.ID, "policy_version_id": rule.VersionID,
			"setting": rule.ObservationKey, "observed": observed, "expected": rule.Expected,
			"compliant": compliant, "status": status, "remediation_guidance": rule.RemediationGuidance,
		}
		if findingID != "" {
			result["finding_id"] = findingID
		}
		results = append(results, result)
		outcomes[expectedKey] = evaluationOutcome{
			Compliant: &compliantValue, FindingID: findingID, PolicyID: rule.ID,
		}
	}

	for _, item := range baselines {
		keys := make([]string, 0, len(item.State))
		for key := range item.State {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			expected := item.State[key]
			expectedKey := evaluationRequirementKey(key, expected)
			if outcome, covered := outcomes[expectedKey]; covered {
				result := map[string]interface{}{
					"kind": "baseline", "baseline_id": item.ID, "setting": key,
					"expected": expected, "compliant": outcome.Compliant,
					"status": "covered_by_policy", "policy_id": outcome.PolicyID,
				}
				if outcome.FindingID != "" {
					result["finding_id"] = outcome.FindingID
				}
				results = append(results, result)
				continue
			}
			observed, found, err := latestObservedValue(ctx, tx, user.OrganisationID, payload.ResourceID, key)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to load resource observations.", nil)
				return
			}
			if !found {
				results = append(results, map[string]interface{}{
					"kind": "baseline", "baseline_id": item.ID, "setting": key,
					"expected": expected, "compliant": nil, "status": "inconclusive",
				})
				continue
			}
			compliant := reflect.DeepEqual(observed, expected)
			deduplicationKey := "baseline:" + item.ID + ":" + key
			evidence := map[string]interface{}{
				"kind": "baseline", "baseline_id": item.ID, "setting": key,
				"observed": observed, "expected": expected,
			}
			var findingID string
			if compliant {
				ids, err := resolveEvaluationFindings(ctx, tx, user.OrganisationID, payload.ResourceID, deduplicationKey, now)
				if err != nil {
					writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to resolve baseline findings.", nil)
					return
				}
				resolvedFindingIDs = append(resolvedFindingIDs, ids...)
			} else {
				finding, created, err := upsertEvaluationFinding(ctx, tx, user.OrganisationID, payload.ResourceID,
					"", deduplicationKey, "Baseline drift: "+item.Name+" - "+key,
					item.Description, "medium", "baseline", evidence, now)
				if err != nil {
					writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to persist baseline findings.", nil)
					return
				}
				findingID = finding.ID
				updatedFindings = append(updatedFindings, evaluatedFinding{Finding: finding, Created: created})
				if created {
					createdFindings = append(createdFindings, finding)
				}
			}
			status := "finding"
			if compliant {
				status = "compliant"
			}
			result := map[string]interface{}{
				"kind": "baseline", "baseline_id": item.ID, "setting": key,
				"observed": observed, "expected": expected,
				"compliant": compliant, "status": status,
			}
			if findingID != "" {
				result["finding_id"] = findingID
			}
			results = append(results, result)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to commit policy evaluation.", nil)
		return
	}

	s.mu.Lock()
	for _, item := range updatedFindings {
		s.findings[item.Finding.ID] = item.Finding
	}
	for _, findingID := range resolvedFindingIDs {
		if finding, exists := s.findings[findingID]; exists {
			finding.Status = "resolved"
			s.findings[findingID] = finding
		}
	}
	s.mu.Unlock()
	for _, finding := range createdFindings {
		s.auditEvent("system", "finding.created", "finding", finding.ID, requestID(r), finding.Evidence)
	}

	allCompliant := len(results) > 0
	for _, result := range results {
		if result["compliant"] != true {
			allCompliant = false
		}
	}
	writeJSON(w, r, http.StatusOK, map[string]interface{}{
		"resource_id": payload.ResourceID, "compliant": allCompliant, "results": results,
	})
}

func loadPolicyRules(ctx context.Context, tx pgx.Tx, organisationID, policyID string) ([]policyRule, error) {
	rows, err := tx.Query(ctx,
		`SELECT p.id::text,p.name,p.description,p.category,p.severity,p.remediation_guidance,
		        pv.id::text,pv.definition
		 FROM policies p
		 JOIN LATERAL (
		   SELECT id,definition FROM policy_versions
		   WHERE policy_id=p.id ORDER BY version DESC LIMIT 1
		 ) pv ON TRUE
		 WHERE p.organisation_id=$1 AND p.status='enabled' AND ($2='' OR p.id::text=$2)
		 ORDER BY p.name`,
		organisationID, policyID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rules := make([]policyRule, 0)
	for rows.Next() {
		var rule policyRule
		var definition []byte
		if err := rows.Scan(&rule.ID, &rule.Name, &rule.Description, &rule.Category,
			&rule.Severity, &rule.RemediationGuidance, &rule.VersionID, &definition); err != nil {
			return nil, err
		}
		parsed, err := parsePolicyRule(rule.ID, rule.VersionID, rule.Name, rule.Description,
			rule.Category, rule.Severity, rule.RemediationGuidance, definition)
		if err != nil {
			return nil, err
		}
		rules = append(rules, parsed)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return rules, nil
}

func loadApplicableBaselines(
	ctx context.Context,
	tx pgx.Tx,
	organisationID, environmentID string,
	include bool,
) ([]baseline, error) {
	if !include {
		return nil, nil
	}
	rows, err := tx.Query(ctx,
		`SELECT id::text,name,description,resource_type,COALESCE(environment_id::text,''),
		        state,status,created_at
		 FROM baselines
		 WHERE organisation_id=$1 AND status='active'
		   AND (environment_id IS NULL OR environment_id=$2)
		   AND resource_type='linux_server'
		 ORDER BY name`,
		organisationID, environmentID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]baseline, 0)
	for rows.Next() {
		var item baseline
		var state []byte
		if err := rows.Scan(&item.ID, &item.Name, &item.Description, &item.ResourceType,
			&item.Environment, &state, &item.Status, &item.CreatedAt); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(state, &item.State); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func latestObservedValue(
	ctx context.Context,
	tx pgx.Tx,
	organisationID, resourceID, key string,
) (interface{}, bool, error) {
	var raw []byte
	err := tx.QueryRow(ctx,
		`SELECT value FROM observations
		 WHERE organisation_id=$1 AND resource_id=$2 AND observation_key=$3
		 ORDER BY observed_at DESC,ingested_at DESC LIMIT 1`,
		organisationID, resourceID, key).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	var value interface{}
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, false, err
	}
	return value, true, nil
}

func evaluationRequirementKey(setting string, expected interface{}) string {
	raw, _ := json.Marshal(expected)
	return setting + ":" + string(raw)
}

func upsertEvaluationFinding(
	ctx context.Context,
	tx pgx.Tx,
	organisationID, resourceID, policyVersionID, deduplicationKey, title, description,
	severity, category string,
	evidence map[string]interface{},
	now time.Time,
) (Finding, bool, error) {
	evidenceJSON, err := json.Marshal(evidence)
	if err != nil {
		return Finding{}, false, err
	}
	var finding Finding
	var firstDetected time.Time
	err = tx.QueryRow(ctx,
		`SELECT id::text,first_detected_at FROM findings
		 WHERE organisation_id=$1 AND resource_id=$2 AND deduplication_key=$3
		   AND status NOT IN ('resolved','false_positive')
		 ORDER BY last_detected_at DESC LIMIT 1 FOR UPDATE`,
		organisationID, resourceID, deduplicationKey).Scan(&finding.ID, &firstDetected)
	created := false
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Finding{}, false, err
	}
	if errors.Is(err, pgx.ErrNoRows) {
		finding.ID = id("finding")
		_, insertErr := tx.Exec(ctx,
			`INSERT INTO findings
			 (id,organisation_id,resource_id,policy_version_id,title,description,severity,status,
			  deduplication_key,evidence,first_detected_at,last_detected_at,category)
			 VALUES ($1,$2,$3,NULLIF($4,'')::uuid,$5,$6,$7,'active',$8,$9,$10,$10,$11)
			 ON CONFLICT (resource_id,deduplication_key)
			 WHERE status NOT IN ('resolved','false_positive') DO NOTHING`,
			finding.ID, organisationID, resourceID, policyVersionID, title, description,
			severity, deduplicationKey, evidenceJSON, now, category)
		if insertErr != nil {
			return Finding{}, false, insertErr
		}
		var inserted bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1)`, finding.ID).Scan(&inserted); err != nil {
			return Finding{}, false, err
		}
		created = inserted
		if !inserted {
			if err := tx.QueryRow(ctx,
				`SELECT id::text,first_detected_at FROM findings
				 WHERE organisation_id=$1 AND resource_id=$2 AND deduplication_key=$3 AND status='active'
				 FOR UPDATE`,
				organisationID, resourceID, deduplicationKey).Scan(&finding.ID, &firstDetected); err != nil {
				return Finding{}, false, err
			}
		} else {
			firstDetected = now
		}
	} else {
		_, err = tx.Exec(ctx,
			`UPDATE findings SET policy_version_id=NULLIF($1,'')::uuid,title=$2,description=$3,
			 severity=$4,category=$5,status='active',evidence=$6,last_detected_at=$7,resolution_time=NULL
			 WHERE id=$8`,
			policyVersionID, title, description, severity, category, evidenceJSON, now, finding.ID)
		if err != nil {
			return Finding{}, false, err
		}
	}
	finding.ResourceID = resourceID
	finding.Title = title
	finding.Description = description
	finding.Severity = severity
	finding.Category = category
	finding.Status = "active"
	finding.Evidence = evidence
	finding.FirstDetected = firstDetected
	finding.LastDetected = now
	return finding, created, nil
}

func resolveEvaluationFindings(
	ctx context.Context,
	tx pgx.Tx,
	organisationID, resourceID, deduplicationKey string,
	now time.Time,
) ([]string, error) {
	rows, err := tx.Query(ctx,
		`UPDATE findings SET status='resolved',resolution_time=$1
		 WHERE organisation_id=$2 AND resource_id=$3 AND deduplication_key=$4
		   AND status NOT IN ('resolved','false_positive')
		 RETURNING id::text`,
		now, organisationID, resourceID, deduplicationKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
