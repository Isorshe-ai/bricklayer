package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"
)

type Envelope struct {
	Data interface{} `json:"data,omitempty"`
	Meta Meta        `json:"meta"`
}
type Meta struct {
	RequestID string `json:"request_id"`
}
type ErrorEnvelope struct {
	Error struct {
		Code    string      `json:"code"`
		Message string      `json:"message"`
		Details interface{} `json:"details,omitempty"`
	} `json:"error"`
	Meta Meta `json:"meta"`
}

type Environment struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Slug      string    `json:"slug"`
	Type      string    `json:"environment_type"`
	CreatedAt time.Time `json:"created_at"`
}
type Resource struct {
	ID              string    `json:"id"`
	EnvironmentID   string    `json:"environment_id"`
	EnvironmentName string    `json:"environment_name"`
	Name            string    `json:"name"`
	Hostname        string    `json:"hostname"`
	Address         string    `json:"address"`
	Status          string    `json:"status"`
	LastDiscovery   time.Time `json:"last_discovery"`
	DiscoveryMethod string    `json:"discovery_method"`
	OperatingSystem string    `json:"operating_system"`
	OSVersion       string    `json:"os_version"`
}
type Observation struct {
	ID         string      `json:"id"`
	ResourceID string      `json:"resource_id"`
	Type       string      `json:"type"`
	Key        string      `json:"key"`
	Value      interface{} `json:"value"`
	Source     string      `json:"source"`
	ObservedAt time.Time   `json:"observed_at"`
}
type Finding struct {
	ID            string      `json:"id"`
	ResourceID    string      `json:"resource_id"`
	Title         string      `json:"title"`
	Description   string      `json:"description"`
	Severity      string      `json:"severity"`
	Category      string      `json:"category"`
	Status        string      `json:"status"`
	Evidence      interface{} `json:"evidence"`
	FirstDetected time.Time   `json:"first_detected"`
	LastDetected  time.Time   `json:"last_detected"`
}
type Plan struct {
	ID              string                 `json:"id"`
	FindingID       string                 `json:"finding_id"`
	ResourceID      string                 `json:"resource_id"`
	Adapter         string                 `json:"adapter"`
	ActionType      string                 `json:"action_type"`
	Parameters      map[string]interface{} `json:"parameters"`
	ExpectedOutcome map[string]interface{} `json:"expected_outcome"`
	Version         int                    `json:"plan_version"`
	Status          string                 `json:"status"`
	Creator         string                 `json:"creator"`
	ExpiresAt       time.Time              `json:"expires_at"`
	Approval        *Approval              `json:"approval,omitempty"`
}
type Approval struct {
	Approver    string    `json:"approver"`
	Decision    string    `json:"decision"`
	Comment     string    `json:"comment"`
	PlanVersion int       `json:"plan_version"`
	DecidedAt   time.Time `json:"decided_at"`
}
type Execution struct {
	ID             string     `json:"id"`
	PlanID         string     `json:"plan_id"`
	Status         string     `json:"status"`
	Adapter        string     `json:"adapter"`
	IdempotencyKey string     `json:"idempotency_key"`
	StartedAt      time.Time  `json:"started_at"`
	CompletedAt    *time.Time `json:"completed_at,omitempty"`
	Output         string     `json:"output"`
}
type AuditEvent struct {
	ID            string      `json:"id"`
	Actor         string      `json:"actor"`
	Action        string      `json:"action"`
	TargetType    string      `json:"target_type"`
	TargetID      string      `json:"target_id"`
	CorrelationID string      `json:"correlation_id"`
	Metadata      interface{} `json:"metadata"`
	CreatedAt     time.Time   `json:"created_at"`
}

type AuthUser struct {
	ID             string `json:"id"`
	Email          string `json:"email"`
	DisplayName    string `json:"display_name"`
	OrganisationID string `json:"organisation_id"`
	Role           string `json:"role"`
}

type Store struct {
	mu           sync.RWMutex
	db           *pgxpool.Pool
	startupErr   error
	environments map[string]Environment
	resources    map[string]Resource
	observations []Observation
	findings     map[string]Finding
	plans        map[string]Plan
	executions   map[string]Execution
	audit        []AuditEvent
	nextPlan     int
}

func newStore() *Store {
	s := &Store{
		environments: make(map[string]Environment),
		resources:    make(map[string]Resource),
		findings:     make(map[string]Finding),
		plans:        make(map[string]Plan),
		executions:   make(map[string]Execution),
		nextPlan:     1,
	}
	env := Environment{ID: "00000000-0000-0000-0000-000000000002", Name: "Production", Slug: "production", Type: "production", CreatedAt: time.Now().UTC()}
	s.environments[env.ID] = env
	if databaseURL := os.Getenv("DATABASE_URL"); databaseURL != "" {
		db, err := pgxpool.New(context.Background(), databaseURL)
		if err != nil {
			log.Printf("database connection configuration failed: %v", err)
		} else if err := db.Ping(context.Background()); err != nil {
			log.Printf("database unavailable: %v", err)
			db.Close()
		} else {
			s.db = db
			s.startupErr = s.ensureBootstrapUser(context.Background())
			ctx := context.Background()
			rows, err := s.db.Query(ctx, `SELECT id::text,environment_id::text,name,COALESCE(hostname,''),COALESCE(primary_ip,''),status,COALESCE(last_discovery,created_at) FROM resources`)
			if err == nil {
				for rows.Next() {
					var resource Resource
					if scanErr := rows.Scan(&resource.ID, &resource.EnvironmentID, &resource.Name, &resource.Hostname, &resource.Address, &resource.Status, &resource.LastDiscovery); scanErr == nil {
						s.resources[resource.ID] = resource
					}
				}
				rows.Close()
			}
			observationRows, err := s.db.Query(ctx, `SELECT id::text,resource_id::text,observation_type,observation_key,value,source,observed_at FROM observations`)
			if err == nil {
				for observationRows.Next() {
					var observation Observation
					var value []byte
					if scanErr := observationRows.Scan(&observation.ID, &observation.ResourceID, &observation.Type, &observation.Key, &value, &observation.Source, &observation.ObservedAt); scanErr == nil {
						_ = json.Unmarshal(value, &observation.Value)
						s.observations = append(s.observations, observation)
					}
				}
				observationRows.Close()
			}
			findingRows, err := s.db.Query(ctx, `SELECT id::text,resource_id::text,title,description,severity,category,status,evidence,first_detected_at,last_detected_at FROM findings`)
			if err == nil {
				for findingRows.Next() {
					var finding Finding
					var evidence []byte
					if scanErr := findingRows.Scan(&finding.ID, &finding.ResourceID, &finding.Title, &finding.Description, &finding.Severity, &finding.Category, &finding.Status, &evidence, &finding.FirstDetected, &finding.LastDetected); scanErr == nil {
						_ = json.Unmarshal(evidence, &finding.Evidence)
						s.findings[finding.ID] = finding
					}
				}
				findingRows.Close()
			}
			auditRows, err := s.db.Query(ctx, `SELECT id::text,COALESCE(actor_id,''),action,target_type,target_id,COALESCE(correlation_id,''),metadata,created_at FROM audit_events ORDER BY created_at`)
			if err == nil {
				for auditRows.Next() {
					var event AuditEvent
					var metadata []byte
					if scanErr := auditRows.Scan(&event.ID, &event.Actor, &event.Action, &event.TargetType, &event.TargetID, &event.CorrelationID, &metadata, &event.CreatedAt); scanErr == nil {
						_ = json.Unmarshal(metadata, &event.Metadata)
						s.audit = append(s.audit, event)
					}
				}
				auditRows.Close()
			}
		}
	}
	return s
}

func id(prefix string) string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	full := make([]byte, 16)
	copy(full, b)
	_, _ = rand.Read(full[12:])
	return fmt.Sprintf("%x-%x-%x-%x-%x", full[0:4], full[4:6], full[6:8], full[8:10], full[10:16])
}

func validEnvironmentSlug(slug string) bool {
	if slug == "" || slug[0] == '-' || slug[len(slug)-1] == '-' {
		return false
	}
	lastWasHyphen := false
	for _, char := range slug {
		if char == '-' {
			if lastWasHyphen {
				return false
			}
			lastWasHyphen = true
			continue
		}
		if (char < 'a' || char > 'z') && (char < '0' || char > '9') {
			return false
		}
		lastWasHyphen = false
	}
	return true
}

func requestID(r *http.Request) string {
	if v := r.Header.Get("X-Request-ID"); v != "" {
		return v
	}
	return id("req")
}

func writeJSON(w http.ResponseWriter, r *http.Request, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Envelope{Data: data, Meta: Meta{RequestID: requestID(r)}})
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, message string, details interface{}) {
	var e ErrorEnvelope
	e.Error.Code = code
	e.Error.Message = message
	e.Error.Details = details
	e.Meta.RequestID = requestID(r)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(e)
}

func decode(w http.ResponseWriter, r *http.Request, v interface{}) bool {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", err.Error(), nil)
		return false
	}
	return true
}

func (s *Store) auditEvent(actor, action, targetType, targetID, correlation string, metadata interface{}) {
	s.audit = append(s.audit, AuditEvent{ID: id("audit"), Actor: actor, Action: action, TargetType: targetType, TargetID: targetID, CorrelationID: correlation, Metadata: metadata, CreatedAt: time.Now().UTC()})
	if s.db != nil {
		payload, err := json.Marshal(metadata)
		if err != nil {
			payload = []byte("{}")
		}
		_, _ = s.db.Exec(context.Background(),
			`INSERT INTO audit_events (organisation_id, actor_type, actor_id, action, target_type, target_id, correlation_id, metadata)
			 VALUES ('00000000-0000-0000-0000-000000000001',$1,$2,$3,$4,$5,$6,$7)`,
			"user", actor, action, targetType, targetID, correlation, payload)
	}
}

func sessionTokenHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return fmt.Sprintf("%x", sum)
}

func (s *Store) ensureBootstrapUser(ctx context.Context) error {
	email := os.Getenv("BRICKLAYER_BOOTSTRAP_EMAIL")
	password := os.Getenv("BRICKLAYER_BOOTSTRAP_PASSWORD")
	approverEmail := os.Getenv("BRICKLAYER_APPROVER_EMAIL")
	approverPassword := os.Getenv("BRICKLAYER_APPROVER_PASSWORD")
	if email == "" || password == "" || approverEmail == "" || approverPassword == "" {
		return fmt.Errorf("bootstrap owner and approver email/password environment variables are required")
	}
	if email == approverEmail || password == approverPassword {
		return fmt.Errorf("bootstrap accounts require distinct emails and passwords")
	}
	hash, err := s.bootstrapPasswordHash(ctx, email, password)
	if err != nil {
		return fmt.Errorf("create bootstrap owner password hash: %w", err)
	}
	approverHash, err := s.bootstrapPasswordHash(ctx, approverEmail, approverPassword)
	if err != nil {
		return fmt.Errorf("create bootstrap approver password hash: %w", err)
	}
	var userID string
	err = s.db.QueryRow(ctx,
		`INSERT INTO users (email,password_hash,display_name)
		 VALUES ($1,$2,'Bricklayer Administrator')
		 ON CONFLICT (email) DO UPDATE SET display_name=EXCLUDED.display_name
		 RETURNING id::text`,
		email, string(hash)).Scan(&userID)
	if err != nil {
		return fmt.Errorf("ensure bootstrap owner account: %w", err)
	}
	_, err = s.db.Exec(ctx,
		`INSERT INTO organisation_memberships (organisation_id,user_id,role)
		 VALUES ('00000000-0000-0000-0000-000000000001',$1,'owner')
		 ON CONFLICT (organisation_id,user_id) DO NOTHING`,
		userID)
	if err != nil {
		return fmt.Errorf("ensure bootstrap owner membership: %w", err)
	}

	var approverID string
	err = s.db.QueryRow(ctx,
		`INSERT INTO users (email,password_hash,display_name)
		 VALUES ($1,$2,'Bricklayer Approver')
		 ON CONFLICT (email) DO UPDATE SET display_name=EXCLUDED.display_name
		 RETURNING id::text`,
		approverEmail, string(approverHash)).Scan(&approverID)
	if err != nil {
		return fmt.Errorf("ensure bootstrap approver account: %w", err)
	}
	_, err = s.db.Exec(ctx,
		`INSERT INTO organisation_memberships (organisation_id,user_id,role)
		 VALUES ('00000000-0000-0000-0000-000000000001',$1,'approver')
		 ON CONFLICT (organisation_id,user_id) DO NOTHING`,
		approverID)
	if err != nil {
		return fmt.Errorf("ensure bootstrap approver membership: %w", err)
	}
	return nil
}

func (s *Store) bootstrapPasswordHash(ctx context.Context, email, password string) (string, error) {
	var existingHash string
	err := s.db.QueryRow(ctx, `SELECT password_hash FROM users WHERE email=$1`, email).Scan(&existingHash)
	if err == nil {
		if err := validateBootstrapPassword(password, existingHash, true); err != nil {
			return "", err
		}
		return existingHash, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("look up existing bootstrap account: %w", err)
	}
	if err := validateBootstrapPassword(password, "", false); err != nil {
		return "", err
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return "", fmt.Errorf("hash bootstrap password: %w", err)
	}
	return string(hash), nil
}

func validateBootstrapPassword(password, existingHash string, accountExists bool) error {
	if accountExists {
		if err := bcrypt.CompareHashAndPassword([]byte(existingHash), []byte(password)); err != nil {
			return fmt.Errorf("configured password does not match the existing bootstrap account")
		}
		return nil
	}
	if len(password) < 16 {
		return fmt.Errorf("new bootstrap passwords must be at least 16 characters")
	}
	return nil
}

func (s *Store) authenticate(r *http.Request) (AuthUser, bool) {
	if s.db == nil {
		return AuthUser{}, false
	}
	cookie, err := r.Cookie("bricklayer_session")
	if err != nil || cookie.Value == "" {
		return AuthUser{}, false
	}
	var user AuthUser
	err = s.db.QueryRow(r.Context(),
		`SELECT u.id::text,u.email,u.display_name,s.organisation_id::text,m.role
		 FROM sessions s
		 JOIN users u ON u.id=s.user_id
		 JOIN organisation_memberships m ON m.user_id=u.id AND m.organisation_id=s.organisation_id
		 WHERE s.token_hash=$1 AND s.expires_at>NOW() AND u.active=true`,
		sessionTokenHash(cookie.Value)).Scan(&user.ID, &user.Email, &user.DisplayName, &user.OrganisationID, &user.Role)
	return user, err == nil
}

func (s *Store) requireAuth(w http.ResponseWriter, r *http.Request) (AuthUser, bool) {
	user, ok := s.authenticate(r)
	if !ok {
		writeError(w, r, http.StatusUnauthorized, "UNAUTHENTICATED", "Authentication required.", nil)
		return AuthUser{}, false
	}
	return user, true
}

func remediationPlanHash(plan Plan) string {
	payload, _ := json.Marshal(struct {
		FindingID       string                 `json:"finding_id"`
		ResourceID      string                 `json:"resource_id"`
		Adapter         string                 `json:"adapter"`
		ActionType      string                 `json:"action_type"`
		Parameters      map[string]interface{} `json:"parameters"`
		ExpectedOutcome map[string]interface{} `json:"expected_outcome"`
		Version         int                    `json:"plan_version"`
	}{
		FindingID:       plan.FindingID,
		ResourceID:      plan.ResourceID,
		Adapter:         plan.Adapter,
		ActionType:      plan.ActionType,
		Parameters:      plan.Parameters,
		ExpectedOutcome: plan.ExpectedOutcome,
		Version:         plan.Version,
	})
	sum := sha256.Sum256(payload)
	return fmt.Sprintf("%x", sum)
}

func validateRemediationPlan(plan Plan) error {
	if plan.Adapter != "native" && plan.Adapter != "ansible" {
		return fmt.Errorf("unsupported remediation adapter")
	}
	if plan.Adapter == "native" {
		if plan.ActionType != "ssh.disable_password_authentication" {
			return fmt.Errorf("unsupported native action")
		}
		if fmtString(plan.Parameters["target"]) != "/etc/ssh/sshd_config" ||
			fmtString(plan.Parameters["setting"]) != "PasswordAuthentication" ||
			fmtString(plan.Parameters["value"]) != "no" {
			return fmt.Errorf("invalid SSH remediation parameters")
		}
		if fmtString(plan.ExpectedOutcome["setting"]) != "PasswordAuthentication" ||
			fmtString(plan.ExpectedOutcome["value"]) != "no" {
			return fmt.Errorf("invalid remediation expected outcome")
		}
	}
	if plan.Adapter == "ansible" {
		if plan.ActionType != "ansible.playbook" {
			return fmt.Errorf("unsupported Ansible action")
		}
		if err := validateAnsiblePlanSnapshot(plan.Parameters); err != nil {
			return err
		}
		if err := validateAnsibleExpectedOutcome(plan.ExpectedOutcome); err != nil {
			return err
		}
	}
	return nil
}

func agentCredential(r *http.Request) string {
	if credential := r.Header.Get("X-Agent-Credential"); credential != "" {
		return credential
	}
	authorization := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(authorization), "bearer ") {
		return strings.TrimSpace(authorization[len("Bearer "):])
	}
	return ""
}

func (s *Store) authenticateAgent(r *http.Request) (organisationID, environmentID, agentID, resourceID string, ok bool) {
	credential := agentCredential(r)
	if s.db == nil || credential == "" {
		return "", "", "", "", false
	}
	err := s.db.QueryRow(r.Context(),
		`SELECT organisation_id::text,environment_id::text,id::text,COALESCE(resource_id::text,'')
		 FROM agents WHERE credential_hash=$1 AND revoked_at IS NULL`,
		sessionTokenHash(credential)).Scan(&organisationID, &environmentID, &agentID, &resourceID)
	return organisationID, environmentID, agentID, resourceID, err == nil
}

func main() {
	s := newStore()
	if s.db == nil {
		log.Fatal("DATABASE_URL must point to a healthy PostgreSQL database")
	}
	if s.startupErr != nil {
		log.Fatalf("bootstrap account initialization failed: %v", s.startupErr)
	}
	allowedOrigins, err := configuredAllowedOrigins(os.Getenv("BRICKLAYER_ALLOWED_ORIGINS"))
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()

	mux.HandleFunc("/api/v1/health/live", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, r, 200, map[string]string{"status": "live"})
	})
	mux.HandleFunc("/api/v1/health/ready", func(w http.ResponseWriter, r *http.Request) {
		status := "ready"
		database := "connected"
		if s.db == nil {
			status = "not_ready"
			database = "unavailable"
			writeJSON(w, r, 503, map[string]string{"status": status, "database": database})
			return
		}
		if err := s.db.Ping(r.Context()); err != nil {
			status = "not_ready"
			database = "unavailable"
			writeJSON(w, r, 503, map[string]string{"status": status, "database": database})
			return
		}
		writeJSON(w, r, 200, map[string]string{"status": status, "database": database})
	})

	mux.HandleFunc("/api/v1/ansible/adapters", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		switch r.Method {
		case http.MethodGet:
			rows, err := s.db.Query(r.Context(),
				`SELECT id::text,name,playbook_path,verification_playbook_path,COALESCE(runtime_path,''),timeout_seconds,active
				 FROM ansible_adapters WHERE organisation_id=$1 ORDER BY name`,
				user.OrganisationID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to list Ansible adapters.", nil)
				return
			}
			defer rows.Close()
			type Adapter struct {
				ID                       string `json:"id"`
				Name                     string `json:"name"`
				PlaybookPath             string `json:"playbook_path"`
				VerificationPlaybookPath string `json:"verification_playbook_path"`
				RuntimePath              string `json:"runtime_path"`
				TimeoutSeconds           int    `json:"timeout_seconds"`
				Active                   bool   `json:"active"`
			}
			out := make([]Adapter, 0)
			for rows.Next() {
				var adapter Adapter
				if err := rows.Scan(&adapter.ID, &adapter.Name, &adapter.PlaybookPath, &adapter.VerificationPlaybookPath, &adapter.RuntimePath, &adapter.TimeoutSeconds, &adapter.Active); err != nil {
					writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to read Ansible adapters.", nil)
					return
				}
				out = append(out, adapter)
			}
			if err := rows.Err(); err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to read Ansible adapters.", nil)
				return
			}
			writeJSON(w, r, http.StatusOK, out)
		case http.MethodPost:
			if user.Role != "owner" && user.Role != "administrator" {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Administrator role required.", nil)
				return
			}
			var payload struct {
				Name                     string `json:"name"`
				PlaybookPath             string `json:"playbook_path"`
				VerificationPlaybookPath string `json:"verification_playbook_path"`
				RuntimePath              string `json:"runtime_path"`
				TimeoutSeconds           int    `json:"timeout_seconds"`
			}
			if !decode(w, r, &payload) {
				return
			}
			payload.Name = strings.TrimSpace(payload.Name)
			payload.PlaybookPath = strings.TrimSpace(payload.PlaybookPath)
			payload.VerificationPlaybookPath = strings.TrimSpace(payload.VerificationPlaybookPath)
			if payload.Name == "" || payload.PlaybookPath == "" || payload.VerificationPlaybookPath == "" {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Name, remediation playbook, and verification playbook are required.", nil)
				return
			}
			remediationPath, _, verificationPath, _, err := resolveAnsibleAdapterPlaybooks(
				ansiblePlaybookRoot(), payload.PlaybookPath, payload.VerificationPlaybookPath)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_PLAYBOOKS", err.Error(), nil)
				return
			}
			runtimePath, err := resolveAnsibleRuntime(strings.TrimSpace(payload.RuntimePath))
			if err != nil {
				writeError(w, r, http.StatusServiceUnavailable, "ANSIBLE_RUNTIME_UNAVAILABLE", err.Error(), nil)
				return
			}
			if payload.TimeoutSeconds == 0 {
				payload.TimeoutSeconds = 300
			}
			if payload.TimeoutSeconds < 1 || payload.TimeoutSeconds > 3600 {
				writeError(w, r, http.StatusBadRequest, "INVALID_TIMEOUT", "Timeout must be between 1 and 3600 seconds.", nil)
				return
			}
			adapterID := id("ansible")
			err = s.db.QueryRow(r.Context(),
				`INSERT INTO ansible_adapters (id,organisation_id,name,playbook_path,verification_playbook_path,runtime_path,timeout_seconds)
				 VALUES ($1,$2,$3,$4,$5,$6,$7)
				 ON CONFLICT (organisation_id,name) DO UPDATE SET playbook_path=EXCLUDED.playbook_path,
				 verification_playbook_path=EXCLUDED.verification_playbook_path,runtime_path=EXCLUDED.runtime_path,
				 timeout_seconds=EXCLUDED.timeout_seconds,active=true
				 RETURNING id::text`,
				adapterID, user.OrganisationID, payload.Name, remediationPath, verificationPath, runtimePath, payload.TimeoutSeconds).Scan(&adapterID)
			if err != nil {
				writeError(w, r, http.StatusConflict, "ADAPTER_REGISTER_FAILED", "Unable to register Ansible adapter.", nil)
				return
			}
			s.auditEvent(user.Email, "ansible.adapter_registered", "ansible_adapter", adapterID, requestID(r), map[string]string{"name": payload.Name})
			writeJSON(w, r, http.StatusCreated, map[string]interface{}{
				"id": adapterID, "name": payload.Name, "playbook_path": remediationPath,
				"verification_playbook_path": verificationPath, "runtime_path": runtimePath,
				"timeout_seconds": payload.TimeoutSeconds, "active": true,
			})
		default:
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
		}
	})

	mux.HandleFunc("/api/v1/auth/login", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		var payload struct {
			Email    string `json:"email"`
			Password string `json:"password"`
		}
		if !decode(w, r, &payload) {
			return
		}
		payload.Email = strings.ToLower(strings.TrimSpace(payload.Email))
		var userID, hash, displayName, storedEmail string
		err := s.db.QueryRow(r.Context(),
			`SELECT id::text,password_hash,display_name,email FROM users WHERE lower(email)=$1 AND active=true`,
			payload.Email).Scan(&userID, &hash, &displayName, &storedEmail)
		if err != nil || bcrypt.CompareHashAndPassword([]byte(hash), []byte(payload.Password)) != nil {
			writeError(w, r, http.StatusUnauthorized, "INVALID_CREDENTIALS", "Invalid email or password.", nil)
			return
		}
		var organisationID, role string
		err = s.db.QueryRow(r.Context(),
			`SELECT organisation_id::text,role FROM organisation_memberships WHERE user_id=$1 ORDER BY role LIMIT 1`,
			userID).Scan(&organisationID, &role)
		if err != nil {
			writeError(w, r, http.StatusForbidden, "NO_ORGANISATION", "User is not a member of an organisation.", nil)
			return
		}
		tokenBytes := make([]byte, 32)
		if _, err := rand.Read(tokenBytes); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SESSION_ERROR", "Unable to create a session.", nil)
			return
		}
		token := fmt.Sprintf("%x", tokenBytes)
		expires := time.Now().UTC().Add(12 * time.Hour)
		_, err = s.db.Exec(r.Context(),
			`INSERT INTO sessions (user_id,organisation_id,token_hash,expires_at) VALUES ($1,$2,$3,$4)`,
			userID, organisationID, sessionTokenHash(token), expires)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "SESSION_ERROR", "Unable to create a session.", nil)
			return
		}
		secure := strings.EqualFold(os.Getenv("BRICKLAYER_COOKIE_SECURE"), "true")
		http.SetCookie(w, &http.Cookie{Name: "bricklayer_session", Value: token, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, Expires: expires})
		s.auditEvent(storedEmail, "auth.login", "user", userID, requestID(r), map[string]string{"organisation_id": organisationID})
		writeJSON(w, r, http.StatusOK, AuthUser{ID: userID, Email: storedEmail, DisplayName: displayName, OrganisationID: organisationID, Role: role})
	})
	mux.HandleFunc("/api/v1/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		if cookie, err := r.Cookie("bricklayer_session"); err == nil {
			_, _ = s.db.Exec(r.Context(), `DELETE FROM sessions WHERE token_hash=$1`, sessionTokenHash(cookie.Value))
		}
		http.SetCookie(w, &http.Cookie{Name: "bricklayer_session", Value: "", Path: "/", HttpOnly: true, MaxAge: -1, SameSite: http.SameSiteLaxMode})
		writeJSON(w, r, http.StatusOK, map[string]bool{"logged_out": true})
	})
	mux.HandleFunc("/api/v1/auth/me", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}
		if user, ok := s.requireAuth(w, r); ok {
			writeJSON(w, r, http.StatusOK, user)
		}
	})
	mux.HandleFunc("/api/v1/auth/accept-invite", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		var payload struct {
			Token       string `json:"token"`
			DisplayName string `json:"display_name"`
			Password    string `json:"password"`
		}
		if !decode(w, r, &payload) {
			return
		}
		payload.Token = strings.TrimSpace(payload.Token)
		payload.DisplayName = strings.TrimSpace(payload.DisplayName)
		if len(payload.Token) != 64 || payload.DisplayName == "" || len(payload.DisplayName) > 120 {
			writeError(w, r, http.StatusBadRequest, "INVALID_INVITATION", "A valid invitation token and display name are required.", nil)
			return
		}
		if err := validateInvitationPassword(payload.Password); err != nil {
			writeError(w, r, http.StatusBadRequest, "INVALID_PASSWORD", err.Error(), nil)
			return
		}
		passwordHash, err := bcrypt.GenerateFromPassword([]byte(payload.Password), bcrypt.DefaultCost)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "PASSWORD_ERROR", "Unable to secure the account password.", nil)
			return
		}
		sessionBytes := make([]byte, 32)
		if _, err := rand.Read(sessionBytes); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SESSION_ERROR", "Unable to create a session.", nil)
			return
		}
		sessionToken := fmt.Sprintf("%x", sessionBytes)
		sessionExpiry := time.Now().UTC().Add(12 * time.Hour)

		tx, err := s.db.Begin(r.Context())
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to accept invitation.", nil)
			return
		}
		defer tx.Rollback(r.Context())
		var inviteID, organisationID, inviteEmail, role string
		err = tx.QueryRow(r.Context(),
			`SELECT id::text,organisation_id::text,email,role
			 FROM organisation_member_invites
			 WHERE token_hash=$1 AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at>NOW()
			 FOR UPDATE`,
			sessionTokenHash(payload.Token)).Scan(&inviteID, &organisationID, &inviteEmail, &role)
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "INVALID_INVITATION", "Invitation is invalid, expired, revoked, or already used.", nil)
			return
		}
		var existingUserID string
		err = tx.QueryRow(r.Context(), `SELECT id::text FROM users WHERE lower(email)=$1`, inviteEmail).Scan(&existingUserID)
		if err == nil {
			writeError(w, r, http.StatusConflict, "ACCOUNT_EXISTS", "An account already exists for this invitation. Ask an administrator to add it to the organisation.", nil)
			return
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to verify invitation account.", nil)
			return
		}
		var userID string
		err = tx.QueryRow(r.Context(),
			`INSERT INTO users (email,password_hash,display_name) VALUES ($1,$2,$3) RETURNING id::text`,
			inviteEmail, string(passwordHash), payload.DisplayName).Scan(&userID)
		if err != nil {
			writeError(w, r, http.StatusConflict, "ACCOUNT_CREATE_FAILED", "Unable to create the invited account.", nil)
			return
		}
		if _, err := tx.Exec(r.Context(),
			`INSERT INTO organisation_memberships (organisation_id,user_id,role) VALUES ($1,$2,$3)`,
			organisationID, userID, role); err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to add the invited account to its organisation.", nil)
			return
		}
		if _, err := tx.Exec(r.Context(),
			`UPDATE organisation_member_invites SET accepted_at=NOW() WHERE id=$1`,
			inviteID); err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to complete invitation.", nil)
			return
		}
		if _, err := tx.Exec(r.Context(),
			`UPDATE organisation_member_invites SET revoked_at=NOW()
			 WHERE lower(email)=$1 AND accepted_at IS NULL AND revoked_at IS NULL`,
			inviteEmail); err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to revoke duplicate invitations.", nil)
			return
		}
		if _, err := tx.Exec(r.Context(),
			`INSERT INTO sessions (user_id,organisation_id,token_hash,expires_at) VALUES ($1,$2,$3,$4)`,
			userID, organisationID, sessionTokenHash(sessionToken), sessionExpiry); err != nil {
			writeError(w, r, http.StatusInternalServerError, "SESSION_ERROR", "Unable to create a session.", nil)
			return
		}
		if err := tx.Commit(r.Context()); err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to accept invitation.", nil)
			return
		}
		secure := strings.EqualFold(os.Getenv("BRICKLAYER_COOKIE_SECURE"), "true")
		http.SetCookie(w, &http.Cookie{Name: "bricklayer_session", Value: sessionToken, Path: "/", HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode, Expires: sessionExpiry})
		s.auditEvent(inviteEmail, "organisation.invitation_accepted", "organisation", organisationID, requestID(r), map[string]string{"role": role})
		writeJSON(w, r, http.StatusCreated, AuthUser{
			ID: userID, Email: inviteEmail, DisplayName: payload.DisplayName,
			OrganisationID: organisationID, Role: role,
		})
	})

	mux.HandleFunc("/api/v1/agents/enrollment-tokens", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
			return
		}
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		var payload struct {
			EnvironmentID string `json:"environment_id"`
			ExpiresIn     int    `json:"expires_in_seconds"`
		}
		if !decode(w, r, &payload) {
			return
		}
		if payload.ExpiresIn <= 0 {
			payload.ExpiresIn = 3600
		}
		if payload.ExpiresIn > 86400 {
			payload.ExpiresIn = 86400
		}
		var count int
		if err := s.db.QueryRow(r.Context(),
			`SELECT count(*) FROM environments WHERE id=$1 AND organisation_id=$2`,
			payload.EnvironmentID, user.OrganisationID).Scan(&count); err != nil || count != 1 {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Environment does not belong to your organisation.", nil)
			return
		}
		tokenBytes := make([]byte, 32)
		if _, err := rand.Read(tokenBytes); err != nil {
			writeError(w, r, http.StatusInternalServerError, "TOKEN_ERROR", "Unable to create enrollment token.", nil)
			return
		}
		token := fmt.Sprintf("%x", tokenBytes)
		expires := time.Now().UTC().Add(time.Duration(payload.ExpiresIn) * time.Second)
		tokenID := id("enroll")
		_, err := s.db.Exec(r.Context(),
			`INSERT INTO agent_enrollment_tokens (id,organisation_id,environment_id,token_hash,expires_at,created_by)
			 VALUES ($1,$2,$3,$4,$5,$6)`,
			tokenID, user.OrganisationID, payload.EnvironmentID, sessionTokenHash(token), expires, user.ID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to create enrollment token.", nil)
			return
		}
		s.auditEvent(user.Email, "agent.enrollment_token_created", "agent_enrollment_token", tokenID, requestID(r), map[string]interface{}{"expires_at": expires})
		writeJSON(w, r, http.StatusCreated, map[string]interface{}{"id": tokenID, "token": token, "expires_at": expires, "single_use": true})
	})

	mux.HandleFunc("/api/v1/agents/enroll", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
			return
		}
		var payload struct {
			EnrollmentToken  string `json:"enrollment_token"`
			AgentVersion     string `json:"agent_version"`
			ResourceIdentity struct {
				MachineID string `json:"machine_id"`
				Hostname  string `json:"hostname"`
			} `json:"resource_identity"`
		}
		if !decode(w, r, &payload) {
			return
		}
		if payload.EnrollmentToken == "" || payload.ResourceIdentity.Hostname == "" {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Enrollment token and hostname are required.", nil)
			return
		}
		var tokenID, organisationID, environmentID string
		err := s.db.QueryRow(r.Context(),
			`UPDATE agent_enrollment_tokens SET consumed_at=NOW()
			 WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at>NOW()
			 RETURNING id::text,organisation_id::text,environment_id::text`,
			sessionTokenHash(payload.EnrollmentToken)).Scan(&tokenID, &organisationID, &environmentID)
		if err != nil {
			writeError(w, r, http.StatusUnauthorized, "INVALID_ENROLLMENT_TOKEN", "Enrollment token is invalid or expired.", nil)
			return
		}
		resourceID := ""
		if payload.ResourceIdentity.MachineID != "" {
			_ = s.db.QueryRow(r.Context(),
				`SELECT id::text FROM resources WHERE organisation_id=$1 AND machine_id=$2`,
				organisationID, payload.ResourceIdentity.MachineID).Scan(&resourceID)
		}
		if resourceID == "" {
			resourceID = id("res")
			_, err = s.db.Exec(r.Context(),
				`INSERT INTO resources (id,organisation_id,environment_id,name,hostname,machine_id,discovery_method,status,last_discovery)
				 VALUES ($1,$2,$3,$4,$5,$6,'agent','healthy',NOW())`,
				resourceID, organisationID, environmentID, payload.ResourceIdentity.Hostname, payload.ResourceIdentity.Hostname, payload.ResourceIdentity.MachineID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to create enrolled resource.", nil)
				return
			}
		} else {
			_, _ = s.db.Exec(r.Context(),
				`UPDATE resources SET environment_id=$1,hostname=$2,status='healthy',last_discovery=NOW(),discovery_method='agent' WHERE id=$3`,
				environmentID, payload.ResourceIdentity.Hostname, resourceID)
		}
		credentialBytes := make([]byte, 32)
		if _, err := rand.Read(credentialBytes); err != nil {
			writeError(w, r, http.StatusInternalServerError, "CREDENTIAL_ERROR", "Unable to create agent credential.", nil)
			return
		}
		credential := fmt.Sprintf("%x", credentialBytes)
		agentID := id("agent")
		version := payload.AgentVersion
		if version == "" {
			version = "0.1.0"
		}
		_, err = s.db.Exec(r.Context(),
			`INSERT INTO agents (id,organisation_id,environment_id,resource_id,name,credential_hash,agent_version,status,last_seen_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,'online',NOW())`,
			agentID, organisationID, environmentID, resourceID, payload.ResourceIdentity.Hostname, sessionTokenHash(credential), version)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to create agent identity.", nil)
			return
		}
		s.auditEvent("agent", "agent.enrolled", "agent", agentID, requestID(r), map[string]string{"resource_id": resourceID})
		writeJSON(w, r, http.StatusCreated, map[string]interface{}{"agent_id": agentID, "resource_id": resourceID, "credential": credential, "version": version})
	})

	mux.HandleFunc("/api/v1/agents/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
			return
		}
		organisationID, _, agentID, _, ok := s.authenticateAgent(r)
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "INVALID_AGENT_CREDENTIAL", "Agent credential is invalid or revoked.", nil)
			return
		}
		var payload struct {
			AgentVersion string `json:"agent_version"`
		}
		if !decode(w, r, &payload) {
			return
		}
		_, _ = s.db.Exec(r.Context(),
			`UPDATE agents SET status='online',last_seen_at=NOW(),agent_version=COALESCE(NULLIF($1,''),agent_version) WHERE id=$2`,
			payload.AgentVersion, agentID)
		writeJSON(w, r, http.StatusOK, map[string]interface{}{"agent_id": agentID, "organisation_id": organisationID, "heartbeat_at": time.Now().UTC()})
	})

	mux.HandleFunc("/api/v1/agents/observations", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
			return
		}
		organisationID, _, agentID, resourceID, ok := s.authenticateAgent(r)
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "INVALID_AGENT_CREDENTIAL", "Agent credential is invalid or revoked.", nil)
			return
		}
		var payload struct {
			ObservedAt   time.Time `json:"observed_at"`
			AgentVersion string    `json:"agent_version"`
			Observations []struct {
				Type  string      `json:"type"`
				Key   string      `json:"key"`
				Value interface{} `json:"value"`
			} `json:"observations"`
		}
		if !decode(w, r, &payload) {
			return
		}
		if len(payload.Observations) == 0 || len(payload.Observations) > 1000 {
			writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Observations must contain between 1 and 1000 entries.", nil)
			return
		}
		observedAt := payload.ObservedAt
		if observedAt.IsZero() {
			observedAt = time.Now().UTC()
		}
		ingested := 0
		for _, item := range payload.Observations {
			if item.Type == "" || item.Key == "" {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Each observation requires type and key.", nil)
				return
			}
			value, err := json.Marshal(item.Value)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Observation value is not valid JSON.", nil)
				return
			}
			observationID := id("obs")
			_, err = s.db.Exec(r.Context(),
				`INSERT INTO observations (id,organisation_id,resource_id,observation_type,observation_key,value,source,observed_at)
				 VALUES ($1,$2,$3,$4,$5,$6,'agent',$7)`,
				observationID, organisationID, resourceID, item.Type, item.Key, value, observedAt)
			if err == nil {
				ingested++
				if item.Key == "machine_id" {
					if machineID, ok := item.Value.(string); ok && machineID != "" {
						_, _ = s.db.Exec(r.Context(), `UPDATE resources SET machine_id=$1 WHERE id=$2`, machineID, resourceID)
					}
				}
				if item.Key == "hostname" {
					if hostname, ok := item.Value.(string); ok && hostname != "" {
						_, _ = s.db.Exec(r.Context(), `UPDATE resources SET hostname=$1 WHERE id=$2`, hostname, resourceID)
					}
				}
			}
		}
		_, _ = s.db.Exec(r.Context(),
			`UPDATE agents SET status='online',last_seen_at=NOW(),agent_version=COALESCE(NULLIF($1,''),agent_version) WHERE id=$2`,
			payload.AgentVersion, agentID)
		_, _ = s.db.Exec(r.Context(), `UPDATE resources SET status='healthy',last_discovery=NOW() WHERE id=$1`, resourceID)
		s.auditEvent("agent", "agent.observations_ingested", "resource", resourceID, requestID(r), map[string]int{"count": ingested})
		writeJSON(w, r, http.StatusAccepted, map[string]int{"ingested": ingested})
	})

	mux.HandleFunc("/api/v1/agents/tasks", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
			return
		}
		organisationID, _, agentID, resourceID, ok := s.authenticateAgent(r)
		if ok {
			_, _ = s.db.Exec(r.Context(), `UPDATE agents SET last_seen_at=NOW(),status='online' WHERE id=$1`, agentID)
			task, err := s.claimAgentTask(r.Context(), organisationID, agentID, resourceID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "TASK_QUEUE_ERROR", "Unable to claim an agent task.", nil)
				return
			}
			tasks := make([]AgentTask, 0, 1)
			if task != nil {
				tasks = append(tasks, *task)
			}
			writeJSON(w, r, http.StatusOK, tasks)
			return
		}
		writeError(w, r, http.StatusUnauthorized, "INVALID_AGENT_CREDENTIAL", "Agent credential is invalid or revoked.", nil)
	})

	mux.HandleFunc("/api/v1/agents/tasks/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
			return
		}
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) != 6 || parts[3] != "tasks" || parts[5] != "result" {
			writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Agent task result endpoint not found.", nil)
			return
		}
		organisationID, _, agentID, resourceID, ok := s.authenticateAgent(r)
		if !ok {
			writeError(w, r, http.StatusUnauthorized, "INVALID_AGENT_CREDENTIAL", "Agent credential is invalid or revoked.", nil)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
		var result AgentTaskResult
		if !decode(w, r, &result) {
			return
		}
		if result.Status != "succeeded" && result.Status != "failed" {
			writeError(w, r, http.StatusBadRequest, "INVALID_TASK_RESULT", "Task result status must be succeeded or failed.", nil)
			return
		}
		if len(result.Output) > 8192 || len(result.ObservedState) > 10 {
			writeError(w, r, http.StatusRequestEntityTooLarge, "TASK_RESULT_TOO_LARGE", "Task result exceeds the allowed size.", nil)
			return
		}
		execution, err := s.completeAgentTask(r.Context(), organisationID, agentID, resourceID, parts[4], result)
		if errors.Is(err, errTaskExpired) {
			writeError(w, r, http.StatusConflict, "TASK_EXPIRED", "The agent task expired before its result was accepted.", nil)
			return
		}
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, r, http.StatusNotFound, "TASK_NOT_FOUND", "Agent task not found.", nil)
			return
		}
		if errors.Is(err, errTaskNotLeased) {
			writeError(w, r, http.StatusConflict, "TASK_NOT_LEASED", "The agent must claim the task before submitting a result.", nil)
			return
		}
		if errors.Is(err, errUnsupportedTaskAction) {
			writeError(w, r, http.StatusBadRequest, "UNSUPPORTED_TASK", "The agent task action is not supported.", nil)
			return
		}
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "TASK_RESULT_ERROR", "Unable to record the agent task result.", nil)
			return
		}
		writeJSON(w, r, http.StatusOK, execution)
	})

	mux.HandleFunc("/api/v1/agents", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		rows, err := s.db.Query(r.Context(),
			`SELECT id::text,name,agent_version,status,COALESCE(last_seen_at,'1970-01-01'),revoked_at,COALESCE(resource_id::text,'')
			 FROM agents WHERE organisation_id=$1 ORDER BY created_at DESC`,
			user.OrganisationID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to list agents.", nil)
			return
		}
		defer rows.Close()
		type Agent struct {
			ID         string     `json:"id"`
			Name       string     `json:"name"`
			Version    string     `json:"agent_version"`
			Status     string     `json:"status"`
			LastSeenAt time.Time  `json:"last_seen_at"`
			RevokedAt  *time.Time `json:"revoked_at,omitempty"`
			ResourceID string     `json:"resource_id"`
		}
		out := make([]Agent, 0)
		for rows.Next() {
			var agent Agent
			if err := rows.Scan(&agent.ID, &agent.Name, &agent.Version, &agent.Status, &agent.LastSeenAt, &agent.RevokedAt, &agent.ResourceID); err == nil {
				out = append(out, agent)
			}
		}
		writeJSON(w, r, http.StatusOK, out)
	})

	mux.HandleFunc("/api/v1/agents/", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 5 || parts[4] != "revoke" {
			writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Agent action not found.", nil)
			return
		}
		if r.Method != http.MethodPost {
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
			return
		}
		agentID := parts[3]
		result, err := s.db.Exec(r.Context(),
			`UPDATE agents SET revoked_at=NOW(),status='revoked' WHERE id=$1 AND organisation_id=$2 AND revoked_at IS NULL`,
			agentID, user.OrganisationID)
		if err != nil || result.RowsAffected() != 1 {
			writeError(w, r, http.StatusNotFound, "AGENT_NOT_FOUND", "Agent not found or already revoked.", nil)
			return
		}
		s.auditEvent(user.Email, "agent.revoked", "agent", agentID, requestID(r), nil)
		writeJSON(w, r, http.StatusOK, map[string]interface{}{"id": agentID, "status": "revoked", "revoked": true})
	})

	mux.HandleFunc("/api/v1/discovery/ssh", s.handleSSHDiscovery)

	mux.HandleFunc("/api/v1/discovery/jobs", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		rows, err := s.db.Query(r.Context(),
			`SELECT id::text,discovery_method,status,target,result,COALESCE(error_summary,''),started_at,completed_at,created_at
			 FROM discovery_jobs WHERE organisation_id=$1 ORDER BY created_at DESC`,
			user.OrganisationID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to list discovery jobs.", nil)
			return
		}
		defer rows.Close()
		type Job struct {
			ID           string      `json:"id"`
			Method       string      `json:"discovery_method"`
			Status       string      `json:"status"`
			Target       interface{} `json:"target"`
			Result       interface{} `json:"result"`
			ErrorSummary string      `json:"error_summary"`
			StartedAt    *time.Time  `json:"started_at,omitempty"`
			CompletedAt  *time.Time  `json:"completed_at,omitempty"`
			CreatedAt    time.Time   `json:"created_at"`
		}
		out := make([]Job, 0)
		for rows.Next() {
			var job Job
			var targetJSON, resultJSON []byte
			if err := rows.Scan(&job.ID, &job.Method, &job.Status, &targetJSON, &resultJSON, &job.ErrorSummary, &job.StartedAt, &job.CompletedAt, &job.CreatedAt); err == nil {
				_ = json.Unmarshal(targetJSON, &job.Target)
				_ = json.Unmarshal(resultJSON, &job.Result)
				out = append(out, job)
			}
		}
		writeJSON(w, r, http.StatusOK, out)
	})

	mux.HandleFunc("/api/v1/discovery/jobs/", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 4 {
			writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Discovery job not found.", nil)
			return
		}
		jobID := parts[3]
		var method, status, errorSummary string
		var targetJSON, resultJSON []byte
		var startedAt, completedAt *time.Time
		err := s.db.QueryRow(r.Context(),
			`SELECT discovery_method,status,target,result,COALESCE(error_summary,''),started_at,completed_at
			 FROM discovery_jobs WHERE id=$1 AND organisation_id=$2`,
			jobID, user.OrganisationID).Scan(&method, &status, &targetJSON, &resultJSON, &errorSummary, &startedAt, &completedAt)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Discovery job not found.", nil)
			return
		}
		var target, result interface{}
		_ = json.Unmarshal(targetJSON, &target)
		_ = json.Unmarshal(resultJSON, &result)
		writeJSON(w, r, http.StatusOK, map[string]interface{}{
			"id": jobID, "discovery_method": method, "status": status, "target": target, "result": result,
			"error_summary": errorSummary, "started_at": startedAt, "completed_at": completedAt,
		})
	})

	mux.HandleFunc("/api/v1/organisations", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		switch r.Method {
		case http.MethodGet:
			rows, err := s.db.Query(r.Context(),
				`SELECT o.id::text,o.name,o.slug,o.created_at
				 FROM organisations o JOIN organisation_memberships m ON m.organisation_id=o.id
				 WHERE m.user_id=$1`,
				user.ID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to list organisations.", nil)
				return
			}
			defer rows.Close()
			type Organisation struct {
				ID        string    `json:"id"`
				Name      string    `json:"name"`
				Slug      string    `json:"slug"`
				CreatedAt time.Time `json:"created_at"`
			}
			out := make([]Organisation, 0)
			for rows.Next() {
				var organisation Organisation
				if err := rows.Scan(&organisation.ID, &organisation.Name, &organisation.Slug, &organisation.CreatedAt); err == nil {
					out = append(out, organisation)
				}
			}
			writeJSON(w, r, http.StatusOK, out)
		case http.MethodPost:
			var payload struct {
				Name string `json:"name"`
				Slug string `json:"slug"`
			}
			if !decode(w, r, &payload) {
				return
			}
			payload.Name = strings.TrimSpace(payload.Name)
			payload.Slug = strings.TrimSpace(strings.ToLower(payload.Slug))
			if payload.Name == "" || payload.Slug == "" {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "name and slug are required.", nil)
				return
			}
			organisationID := id("org")
			var createdAt time.Time
			err := s.db.QueryRow(r.Context(),
				`INSERT INTO organisations (id,name,slug) VALUES ($1,$2,$3)
				 RETURNING created_at`,
				organisationID, payload.Name, payload.Slug).Scan(&createdAt)
			if err != nil {
				writeError(w, r, http.StatusConflict, "ORGANISATION_EXISTS", "Organisation name or slug is unavailable.", nil)
				return
			}
			_, err = s.db.Exec(r.Context(),
				`INSERT INTO organisation_memberships (organisation_id,user_id,role) VALUES ($1,$2,'owner')`,
				organisationID, user.ID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to create organisation membership.", nil)
				return
			}
			s.auditEvent(user.Email, "organisation.created", "organisation", organisationID, requestID(r), map[string]string{"slug": payload.Slug})
			writeJSON(w, r, http.StatusCreated, map[string]interface{}{
				"id": organisationID, "name": payload.Name, "slug": payload.Slug, "created_at": createdAt,
			})
		default:
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	})

	mux.HandleFunc("/api/v1/organisations/", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 5 || parts[0] != "api" || parts[1] != "v1" ||
			parts[2] != "organisations" || (len(parts) != 5 && len(parts) != 6) ||
			parts[4] != "members" {
			writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Organisation resource not found.", nil)
			return
		}
		memberCollection := len(parts) == 5
		organisationID := parts[3]
		var authorisedRole string
		err := s.db.QueryRow(r.Context(),
			`SELECT role FROM organisation_memberships WHERE organisation_id=$1 AND user_id=$2`,
			organisationID, user.ID).Scan(&authorisedRole)
		if err != nil {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Organisation membership required.", nil)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if !memberCollection {
				writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Organisation member not found.", nil)
				return
			}
			rows, err := s.db.Query(r.Context(),
				`SELECT u.id::text,u.email,u.display_name,m.role
				 FROM organisation_memberships m JOIN users u ON u.id=m.user_id
				 WHERE m.organisation_id=$1`,
				organisationID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to list organisation members.", nil)
				return
			}
			defer rows.Close()
			type Member struct {
				ID          string `json:"id"`
				Email       string `json:"email"`
				DisplayName string `json:"display_name"`
				Role        string `json:"role"`
			}
			out := make([]Member, 0)
			for rows.Next() {
				var member Member
				if err := rows.Scan(&member.ID, &member.Email, &member.DisplayName, &member.Role); err != nil {
					writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to read organisation members.", nil)
					return
				}
				out = append(out, member)
			}
			if err := rows.Err(); err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to read organisation members.", nil)
				return
			}
			writeJSON(w, r, http.StatusOK, out)
		case http.MethodPost:
			if !memberCollection {
				writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Organisation member not found.", nil)
				return
			}
			if authorisedRole != "owner" && authorisedRole != "administrator" && authorisedRole != "admin" {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Owner or administrator role required.", nil)
				return
			}
			var payload struct {
				Email string `json:"email"`
				Role  string `json:"role"`
			}
			if !decode(w, r, &payload) {
				return
			}
			payload.Email, err = normalizeOrganisationEmail(payload.Email)
			if err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_EMAIL", err.Error(), nil)
				return
			}
			if !validOrganisationRole(payload.Role) {
				writeError(w, r, http.StatusBadRequest, "INVALID_ROLE", "Role must be owner, administrator, operator, approver, or viewer.", nil)
				return
			}
			if payload.Role == "owner" && authorisedRole != "owner" {
				writeError(w, r, http.StatusForbidden, "OWNER_ROLE_REQUIRED", "Only an owner can grant the owner role.", nil)
				return
			}
			tx, err := s.db.Begin(r.Context())
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to add organisation member.", nil)
				return
			}
			defer tx.Rollback(r.Context())
			var lockedOrganisationID string
			if err := tx.QueryRow(r.Context(), `SELECT id::text FROM organisations WHERE id=$1 FOR UPDATE`, organisationID).Scan(&lockedOrganisationID); err != nil {
				writeError(w, r, http.StatusNotFound, "ORGANISATION_NOT_FOUND", "Organisation not found.", nil)
				return
			}
			err = tx.QueryRow(r.Context(),
				`SELECT role FROM organisation_memberships WHERE organisation_id=$1 AND user_id=$2 FOR UPDATE`,
				organisationID, user.ID).Scan(&authorisedRole)
			if err != nil || (authorisedRole != "owner" && authorisedRole != "administrator" && authorisedRole != "admin") {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Owner or administrator role required.", nil)
				return
			}
			if payload.Role == "owner" && authorisedRole != "owner" {
				writeError(w, r, http.StatusForbidden, "OWNER_ROLE_REQUIRED", "Only an owner can grant the owner role.", nil)
				return
			}
			var memberID string
			var active bool
			err = tx.QueryRow(r.Context(), `SELECT id::text,active FROM users WHERE lower(email)=$1`, payload.Email).Scan(&memberID, &active)
			if errors.Is(err, pgx.ErrNoRows) {
				tokenBytes := make([]byte, 32)
				if _, err := rand.Read(tokenBytes); err != nil {
					writeError(w, r, http.StatusInternalServerError, "INVITATION_ERROR", "Unable to create an invitation.", nil)
					return
				}
				token := fmt.Sprintf("%x", tokenBytes)
				expiresAt := time.Now().UTC().Add(7 * 24 * time.Hour)
				if _, err := tx.Exec(r.Context(),
					`UPDATE organisation_member_invites SET revoked_at=NOW()
					 WHERE organisation_id=$1 AND lower(email)=$2
					   AND accepted_at IS NULL AND revoked_at IS NULL`,
					organisationID, payload.Email); err != nil {
					writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to replace the pending invitation.", nil)
					return
				}
				var inviteID string
				if err := tx.QueryRow(r.Context(),
					`INSERT INTO organisation_member_invites (organisation_id,email,role,token_hash,expires_at,created_by)
					 VALUES ($1,$2,$3,$4,$5,$6) RETURNING id::text`,
					organisationID, payload.Email, payload.Role, sessionTokenHash(token), expiresAt, user.ID).Scan(&inviteID); err != nil {
					writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to create an invitation.", nil)
					return
				}
				if err := tx.Commit(r.Context()); err != nil {
					writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to create an invitation.", nil)
					return
				}
				s.auditEvent(user.Email, "organisation.member_invited", "organisation", organisationID, requestID(r), map[string]string{"email": payload.Email, "role": payload.Role})
				writeJSON(w, r, http.StatusCreated, map[string]interface{}{
					"invitation_id": inviteID, "email": payload.Email, "role": payload.Role,
					"token": token, "expires_at": expiresAt,
				})
				return
			}
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to find the member account.", nil)
				return
			}
			if !active {
				writeError(w, r, http.StatusConflict, "ACCOUNT_DISABLED", "The account is inactive and cannot be added.", nil)
				return
			}
			if memberID == user.ID {
				writeError(w, r, http.StatusConflict, "SELF_ROLE_CHANGE", "You cannot change your own organisation role.", nil)
				return
			}
			var currentRole string
			err = tx.QueryRow(r.Context(),
				`SELECT role FROM organisation_memberships WHERE organisation_id=$1 AND user_id=$2 FOR UPDATE`,
				organisationID, memberID).Scan(&currentRole)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to read the current member role.", nil)
				return
			}
			if currentRole == "owner" && authorisedRole != "owner" {
				writeError(w, r, http.StatusForbidden, "OWNER_ROLE_REQUIRED", "Only an owner can change an owner's role.", nil)
				return
			}
			if currentRole == "owner" && payload.Role != "owner" {
				var ownerCount int
				if err := tx.QueryRow(r.Context(),
					`SELECT count(*) FROM organisation_memberships WHERE organisation_id=$1 AND role='owner'`,
					organisationID).Scan(&ownerCount); err != nil {
					writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to verify owner membership.", nil)
					return
				}
				if ownerCount <= 1 {
					writeError(w, r, http.StatusConflict, "LAST_OWNER", "An organisation must retain at least one owner.", nil)
					return
				}
			}
			if _, err := tx.Exec(r.Context(),
				`INSERT INTO organisation_memberships (organisation_id,user_id,role) VALUES ($1,$2,$3)
				 ON CONFLICT (organisation_id,user_id) DO UPDATE SET role=EXCLUDED.role`,
				organisationID, memberID, payload.Role); err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to add organisation member.", nil)
				return
			}
			if _, err := tx.Exec(r.Context(),
				`UPDATE organisation_member_invites SET revoked_at=NOW()
				 WHERE organisation_id=$1 AND lower(email)=$2
				   AND accepted_at IS NULL AND revoked_at IS NULL`,
				organisationID, payload.Email); err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to revoke obsolete invitations.", nil)
				return
			}
			if err := tx.Commit(r.Context()); err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to add organisation member.", nil)
				return
			}
			s.auditEvent(user.Email, "organisation.member_changed", "organisation", organisationID, requestID(r), map[string]string{"email": payload.Email, "role": payload.Role})
			writeJSON(w, r, http.StatusOK, map[string]string{"email": payload.Email, "role": payload.Role})
		case http.MethodPatch:
			if memberCollection {
				writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Organisation member not found.", nil)
				return
			}
			if authorisedRole != "owner" && authorisedRole != "administrator" && authorisedRole != "admin" {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Owner or administrator role required.", nil)
				return
			}
			var payload struct {
				Role string `json:"role"`
			}
			if !decode(w, r, &payload) {
				return
			}
			if !validOrganisationRole(payload.Role) {
				writeError(w, r, http.StatusBadRequest, "INVALID_ROLE", "Role must be owner, administrator, operator, approver, or viewer.", nil)
				return
			}
			if payload.Role == "owner" && authorisedRole != "owner" {
				writeError(w, r, http.StatusForbidden, "OWNER_ROLE_REQUIRED", "Only an owner can grant the owner role.", nil)
				return
			}
			memberID := parts[5]
			if !validOrganisationMemberID(memberID) {
				writeError(w, r, http.StatusBadRequest, "INVALID_MEMBER_ID", "Member ID must be a UUID.", nil)
				return
			}
			if memberID == user.ID {
				writeError(w, r, http.StatusConflict, "SELF_ROLE_CHANGE", "You cannot change your own organisation role.", nil)
				return
			}
			tx, err := s.db.Begin(r.Context())
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to change member role.", nil)
				return
			}
			defer tx.Rollback(r.Context())
			var lockedOrganisationID string
			if err := tx.QueryRow(r.Context(), `SELECT id::text FROM organisations WHERE id=$1 FOR UPDATE`, organisationID).Scan(&lockedOrganisationID); err != nil {
				writeError(w, r, http.StatusNotFound, "ORGANISATION_NOT_FOUND", "Organisation not found.", nil)
				return
			}
			err = tx.QueryRow(r.Context(),
				`SELECT role FROM organisation_memberships WHERE organisation_id=$1 AND user_id=$2 FOR UPDATE`,
				organisationID, user.ID).Scan(&authorisedRole)
			if err != nil || (authorisedRole != "owner" && authorisedRole != "administrator" && authorisedRole != "admin") {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Owner or administrator role required.", nil)
				return
			}
			if payload.Role == "owner" && authorisedRole != "owner" {
				writeError(w, r, http.StatusForbidden, "OWNER_ROLE_REQUIRED", "Only an owner can grant the owner role.", nil)
				return
			}
			var currentRole, memberEmail string
			err = tx.QueryRow(r.Context(),
				`SELECT m.role,u.email FROM organisation_memberships m JOIN users u ON u.id=m.user_id
				 WHERE m.organisation_id=$1 AND m.user_id=$2 FOR UPDATE OF m`,
				organisationID, memberID).Scan(&currentRole, &memberEmail)
			if errors.Is(err, pgx.ErrNoRows) {
				writeError(w, r, http.StatusNotFound, "MEMBER_NOT_FOUND", "Organisation member not found.", nil)
				return
			}
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to read the current member role.", nil)
				return
			}
			if currentRole == "owner" && authorisedRole != "owner" {
				writeError(w, r, http.StatusForbidden, "OWNER_ROLE_REQUIRED", "Only an owner can change an owner's role.", nil)
				return
			}
			if currentRole == "owner" && payload.Role != "owner" {
				var ownerCount int
				if err := tx.QueryRow(r.Context(),
					`SELECT count(*) FROM organisation_memberships WHERE organisation_id=$1 AND role='owner'`,
					organisationID).Scan(&ownerCount); err != nil {
					writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to verify owner membership.", nil)
					return
				}
				if ownerCount <= 1 {
					writeError(w, r, http.StatusConflict, "LAST_OWNER", "An organisation must retain at least one owner.", nil)
					return
				}
			}
			if _, err := tx.Exec(r.Context(),
				`UPDATE organisation_memberships SET role=$1 WHERE organisation_id=$2 AND user_id=$3`,
				payload.Role, organisationID, memberID); err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to update member role.", nil)
				return
			}
			if err := tx.Commit(r.Context()); err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to update member role.", nil)
				return
			}
			s.auditEvent(user.Email, "organisation.member_role_updated", "organisation", organisationID, requestID(r), map[string]string{"email": memberEmail, "role": payload.Role})
			writeJSON(w, r, http.StatusOK, map[string]string{"member_id": memberID, "email": memberEmail, "role": payload.Role})
		default:
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
		}
	})

	mux.HandleFunc("/api/v1/environments", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		switch r.Method {
		case http.MethodGet:
			if s.db != nil {
				rows, err := s.db.Query(r.Context(),
					`SELECT id::text,name,slug,environment_type,created_at FROM environments WHERE organisation_id=$1`,
					user.OrganisationID)
				if err == nil {
					out := make([]Environment, 0)
					defer rows.Close()
					for rows.Next() {
						var environment Environment
						if err := rows.Scan(&environment.ID, &environment.Name, &environment.Slug, &environment.Type, &environment.CreatedAt); err == nil {
							out = append(out, environment)
						}
					}
					writeJSON(w, r, http.StatusOK, out)
					return
				}
			}
			s.mu.RLock()
			out := make([]Environment, 0, len(s.environments))
			for _, v := range s.environments {
				out = append(out, v)
			}
			s.mu.RUnlock()
			writeJSON(w, r, 200, out)
		case http.MethodPost:
			if user.Role != "owner" && user.Role != "administrator" && user.Role != "admin" {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Owner or administrator role required.", nil)
				return
			}
			var v Environment
			if !decode(w, r, &v) {
				return
			}
			v.Name = strings.TrimSpace(v.Name)
			v.Slug = strings.ToLower(strings.TrimSpace(v.Slug))
			v.Type = strings.TrimSpace(v.Type)
			if v.Name == "" || !validEnvironmentSlug(v.Slug) || v.Type == "" {
				writeError(w, r, http.StatusBadRequest, "INVALID_ENVIRONMENT", "A name, lowercase URL-safe slug, and environment type are required.", nil)
				return
			}
			v.ID = id("env")
			v.CreatedAt = time.Now().UTC()
			if s.db != nil {
				_, err := s.db.Exec(r.Context(),
					`INSERT INTO environments (id,organisation_id,name,slug,environment_type)
					 VALUES ($1,$2,$3,$4,$5)`,
					v.ID, user.OrganisationID, v.Name, v.Slug, v.Type)
				if err != nil {
					writeError(w, r, http.StatusConflict, "ENVIRONMENT_CREATE_FAILED", "Environment could not be created; verify its slug is unique.", nil)
					return
				}
			}
			s.mu.Lock()
			s.environments[v.ID] = v
			s.mu.Unlock()
			s.auditEvent(user.Email, "environment.created", "environment", v.ID, requestID(r), map[string]string{"name": v.Name})
			writeJSON(w, r, 201, v)
		default:
			writeError(w, r, 405, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	})

	mux.HandleFunc("/api/v1/environments/", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 4 {
			writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Environment not found.", nil)
			return
		}
		environmentID := parts[3]
		var environment Environment
		err := s.db.QueryRow(r.Context(),
			`SELECT id::text,name,slug,environment_type,created_at
			 FROM environments WHERE id=$1 AND organisation_id=$2`,
			environmentID, user.OrganisationID).Scan(&environment.ID, &environment.Name, &environment.Slug, &environment.Type, &environment.CreatedAt)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Environment not found.", nil)
			return
		}
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, r, http.StatusOK, environment)
		case http.MethodPatch:
			if user.Role != "owner" && user.Role != "administrator" && user.Role != "admin" {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Owner or administrator role required.", nil)
				return
			}
			var payload struct {
				Name        *string `json:"name"`
				Slug        *string `json:"slug"`
				Description *string `json:"description"`
				Type        *string `json:"environment_type"`
			}
			if !decode(w, r, &payload) {
				return
			}
			if payload.Name != nil {
				environment.Name = *payload.Name
			}
			if payload.Slug != nil {
				environment.Slug = *payload.Slug
			}
			if payload.Type != nil {
				environment.Type = *payload.Type
			}
			_, err := s.db.Exec(r.Context(),
				`UPDATE environments SET name=$1,slug=$2,environment_type=$3 WHERE id=$4 AND organisation_id=$5`,
				environment.Name, environment.Slug, environment.Type, environment.ID, user.OrganisationID)
			if err != nil {
				writeError(w, r, http.StatusConflict, "ENVIRONMENT_UPDATE_FAILED", "Environment could not be updated.", nil)
				return
			}
			s.auditEvent(user.Email, "environment.updated", "environment", environment.ID, requestID(r), map[string]string{"name": environment.Name})
			writeJSON(w, r, http.StatusOK, environment)
		default:
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
		}
	})

	mux.HandleFunc("/api/v1/resources", s.handleResources)
	mux.HandleFunc("/api/v1/resources/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 4 {
			writeError(w, r, 404, "RESOURCE_NOT_FOUND", "Resource not found", nil)
			return
		}
		rid := parts[3]
		user, authenticated := s.requireAuth(w, r)
		if !authenticated {
			return
		}
		var organisationID string
		err := s.db.QueryRow(r.Context(),
			`SELECT organisation_id::text FROM resources WHERE id=$1`,
			rid).Scan(&organisationID)
		if err != nil || organisationID != user.OrganisationID {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Resource does not belong to your organisation.", nil)
			return
		}
		if len(parts) == 4 {
			if r.Method != http.MethodGet {
				writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
				return
			}
			var dbRes Resource
			err := s.db.QueryRow(r.Context(),
				`SELECT r.id::text,r.environment_id::text,COALESCE(e.name,''),r.name,
				        COALESCE(r.hostname,''),COALESCE(r.primary_ip,''),r.status,
				        COALESCE(r.last_discovery,r.created_at),r.discovery_method,
				        COALESCE(os.value->>'name',''),COALESCE(os.value->>'version','')
				 FROM resources r
				 LEFT JOIN environments e ON e.id=r.environment_id
				 LEFT JOIN LATERAL (
				   SELECT value FROM observations
				   WHERE resource_id=r.id AND observation_key='os'
				   ORDER BY observed_at DESC,ingested_at DESC LIMIT 1
				 ) os ON true
				 WHERE r.id=$1 AND r.organisation_id=$2`,
				rid, user.OrganisationID).Scan(
				&dbRes.ID, &dbRes.EnvironmentID, &dbRes.EnvironmentName, &dbRes.Name,
				&dbRes.Hostname, &dbRes.Address, &dbRes.Status, &dbRes.LastDiscovery,
				&dbRes.DiscoveryMethod, &dbRes.OperatingSystem, &dbRes.OSVersion)
			if err != nil {
				writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Resource not found.", nil)
				return
			}
			writeJSON(w, r, 200, dbRes)
			return
		}
		if parts[4] == "discover" {
			if r.Method != http.MethodPost {
				writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
				return
			}
			var organisationID, environmentID, discoveryMethod string
			err := s.db.QueryRow(r.Context(),
				`SELECT organisation_id::text,environment_id::text,discovery_method FROM resources WHERE id=$1`,
				rid).Scan(&organisationID, &environmentID, &discoveryMethod)
			if err != nil || organisationID != user.OrganisationID {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Resource does not belong to your organisation.", nil)
				return
			}
			jobID := id("job")
			target, _ := json.Marshal(map[string]string{"resource_id": rid, "method": discoveryMethod})
			_, err = s.db.Exec(r.Context(),
				`INSERT INTO discovery_jobs (id,organisation_id,environment_id,resource_id,discovery_method,status,target)
				 VALUES ($1,$2,$3,$4,$5,'queued',$6)`,
				jobID, organisationID, environmentID, rid, discoveryMethod, target)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to queue discovery.", nil)
				return
			}
			s.auditEvent(user.Email, "discovery.requested", "discovery_job", jobID, requestID(r), map[string]string{"resource_id": rid})
			writeJSON(w, r, http.StatusAccepted, map[string]interface{}{"id": jobID, "resource_id": rid, "status": "queued"})
			return
		}
		if parts[4] == "observations" {
			if r.Method == http.MethodGet {
				rows, err := s.db.Query(r.Context(),
					`SELECT id::text,resource_id::text,observation_type,observation_key,value,source,observed_at
					 FROM observations WHERE organisation_id=$1 AND resource_id=$2
					 ORDER BY observed_at DESC, ingested_at DESC`,
					user.OrganisationID, rid)
				if err != nil {
					writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to list observations.", nil)
					return
				}
				defer rows.Close()
				out := make([]Observation, 0)
				for rows.Next() {
					var observation Observation
					var value []byte
					if err := rows.Scan(&observation.ID, &observation.ResourceID, &observation.Type, &observation.Key, &value, &observation.Source, &observation.ObservedAt); err == nil {
						if err := json.Unmarshal(value, &observation.Value); err != nil {
							writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "A stored observation has invalid data.", nil)
							return
						}
						out = append(out, observation)
					} else {
						writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to read observations.", nil)
						return
					}
				}
				if err := rows.Err(); err != nil {
					writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to read observations.", nil)
					return
				}
				writeJSON(w, r, 200, out)
				return
			}
			if r.Method == http.MethodPost {
				var v struct {
					Observations []struct {
						Type, Key string
						Value     interface{}
					} `json:"observations"`
					ObservedAt time.Time `json:"observed_at"`
				}
				if !decode(w, r, &v) {
					return
				}
				s.mu.Lock()
				now := time.Now().UTC()
				for _, o := range v.Observations {
					observation := Observation{ID: id("obs"), ResourceID: rid, Type: o.Type, Key: o.Key, Value: o.Value, Source: "agent", ObservedAt: now}
					s.observations = append(s.observations, observation)
					if s.db != nil {
						value, _ := json.Marshal(observation.Value)
						_, _ = s.db.Exec(r.Context(),
							`INSERT INTO observations (id,organisation_id,resource_id,observation_type,observation_key,value,source,observed_at)
							 VALUES ($1,$2,$3,$4,$5,$6,'agent',$7)`,
							observation.ID, user.OrganisationID, rid, observation.Type, observation.Key, value, now)
					}
				}
				s.auditEvent("agent", "observation.ingested", "resource", rid, requestID(r), map[string]int{"count": len(v.Observations)})
				s.mu.Unlock()
				writeJSON(w, r, 201, map[string]int{"ingested": len(v.Observations)})
				return
			}
		}
		writeError(w, r, 404, "RESOURCE_NOT_FOUND", "Resource not found", nil)
	})

	mux.HandleFunc("/api/v1/policies", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		switch r.Method {
		case http.MethodGet:
			rows, err := s.db.Query(r.Context(),
				`SELECT id::text,name,COALESCE(description,''),category,severity,status,COALESCE(remediation_guidance,'')
				 FROM policies WHERE organisation_id=$1 ORDER BY name`,
				user.OrganisationID)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to list policies.", nil)
				return
			}
			defer rows.Close()
			type Policy struct {
				ID                  string `json:"id"`
				Name                string `json:"name"`
				Description         string `json:"description"`
				Category            string `json:"category"`
				Severity            string `json:"severity"`
				Status              string `json:"status"`
				RemediationGuidance string `json:"remediation_guidance"`
			}
			out := make([]Policy, 0)
			for rows.Next() {
				var policy Policy
				if err := rows.Scan(&policy.ID, &policy.Name, &policy.Description, &policy.Category, &policy.Severity, &policy.Status, &policy.RemediationGuidance); err == nil {
					out = append(out, policy)
				}
			}
			writeJSON(w, r, http.StatusOK, out)
		default:
			writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
		}
	})

	mux.HandleFunc("/api/v1/baselines", s.handleBaselines)
	mux.HandleFunc("/api/v1/policies/evaluate", s.handlePolicyEvaluation)
	mux.HandleFunc("/api/v1/findings", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		if s.db != nil {
			rows, err := s.db.Query(r.Context(),
				`SELECT id::text,resource_id::text,title,description,severity,category,status,evidence,first_detected_at,last_detected_at
				 FROM findings WHERE organisation_id=$1 ORDER BY last_detected_at DESC`,
				user.OrganisationID)
			if err == nil {
				out := make([]Finding, 0)
				defer rows.Close()
				for rows.Next() {
					var finding Finding
					var evidence []byte
					if err := rows.Scan(&finding.ID, &finding.ResourceID, &finding.Title, &finding.Description, &finding.Severity, &finding.Category, &finding.Status, &evidence, &finding.FirstDetected, &finding.LastDetected); err == nil {
						_ = json.Unmarshal(evidence, &finding.Evidence)
						out = append(out, finding)
					}
				}
				writeJSON(w, r, http.StatusOK, out)
				return
			}
		}
		s.mu.RLock()
		out := make([]Finding, 0, len(s.findings))
		for _, v := range s.findings {
			out = append(out, v)
		}
		s.mu.RUnlock()
		writeJSON(w, r, 200, out)
	})
	mux.HandleFunc("/api/v1/findings/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 4 {
			writeError(w, r, 404, "RESOURCE_NOT_FOUND", "Finding not found", nil)
			return
		}
		fid := parts[3]
		user, authenticated := s.requireAuth(w, r)
		if !authenticated {
			return
		}
		var organisationID string
		if err := s.db.QueryRow(r.Context(), `SELECT organisation_id::text FROM findings WHERE id=$1`, fid).Scan(&organisationID); err != nil || organisationID != user.OrganisationID {
			writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Finding does not belong to your organisation.", nil)
			return
		}
		s.mu.RLock()
		f, ok := s.findings[fid]
		s.mu.RUnlock()
		if !ok {
			writeError(w, r, 404, "RESOURCE_NOT_FOUND", "Finding not found", nil)
			return
		}
		if len(parts) == 4 {
			if r.Method == http.MethodPatch {
				var payload struct {
					Status     string `json:"status"`
					Assignment string `json:"assignment"`
				}
				if !decode(w, r, &payload) {
					return
				}
				allowed := map[string]bool{"open": true, "active": true, "acknowledged": true, "in_progress": true, "resolved": true, "accepted_risk": true, "false_positive": true}
				if !allowed[payload.Status] {
					writeError(w, r, http.StatusBadRequest, "INVALID_STATUS", "Finding status is not allowed.", nil)
					return
				}
				result, err := s.db.Exec(r.Context(),
					`UPDATE findings SET status=$1,resolution_time=CASE WHEN $1='resolved' THEN NOW() ELSE resolution_time END
					 WHERE id=$2 AND organisation_id=$3`,
					payload.Status, fid, user.OrganisationID)
				if err != nil || result.RowsAffected() != 1 {
					writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Finding not found.", nil)
					return
				}
				if current, exists := s.findings[fid]; exists {
					current.Status = payload.Status
					s.findings[fid] = current
				}
				s.auditEvent(user.Email, "finding.status_changed", "finding", fid, requestID(r), map[string]string{"status": payload.Status, "assignment": payload.Assignment})
				writeJSON(w, r, http.StatusOK, map[string]interface{}{"id": fid, "status": payload.Status, "assignment": payload.Assignment})
				return
			}
			writeJSON(w, r, 200, f)
			return
		}
		if parts[4] == "remediation-plans" {
			if r.Method != http.MethodPost {
				writeError(w, r, 405, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
				return
			}
			user, authenticated := s.requireAuth(w, r)
			if !authenticated {
				return
			}
			if user.Role != "owner" && user.Role != "administrator" && user.Role != "operator" && user.Role != "admin" {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Operator role or higher is required.", nil)
				return
			}
			var payload struct {
				Adapter         string                 `json:"adapter"`
				ActionType      string                 `json:"action_type"`
				Parameters      map[string]interface{} `json:"parameters"`
				ExpectedOutcome map[string]interface{} `json:"expected_outcome"`
			}
			if !decode(w, r, &payload) {
				return
			}
			p := Plan{ID: id("plan"), FindingID: fid, ResourceID: f.ResourceID, Adapter: payload.Adapter, ActionType: payload.ActionType, Parameters: payload.Parameters, ExpectedOutcome: payload.ExpectedOutcome, Version: s.nextPlan, Status: "awaiting_approval", Creator: user.Email, ExpiresAt: time.Now().UTC().Add(24 * time.Hour)}
			if p.Adapter == "ansible" {
				adapterID := fmtString(payload.Parameters["adapter_id"])
				parameters, err := s.prepareAnsiblePlanParameters(r.Context(), user.OrganisationID, adapterID)
				if errors.Is(err, errAnsibleAdapterNotFound) {
					writeError(w, r, http.StatusNotFound, "ANSIBLE_ADAPTER_NOT_FOUND", "An active registered Ansible adapter is required.", nil)
					return
				}
				if err != nil {
					writeError(w, r, http.StatusConflict, "ANSIBLE_ADAPTER_UNAVAILABLE", "The registered Ansible adapter could not be prepared for approval.", nil)
					return
				}
				p.Parameters = parameters
			}
			if err := validateRemediationPlan(p); err != nil {
				writeError(w, r, http.StatusBadRequest, "INVALID_ACTION", err.Error(), nil)
				return
			}
			pHash := remediationPlanHash(p)
			s.mu.Lock()
			s.nextPlan++
			s.plans[p.ID] = p
			s.auditEvent("operator", "remediation.plan_created", "remediation_plan", p.ID, requestID(r), map[string]interface{}{"plan_version": p.Version})
			s.mu.Unlock()
			if s.db != nil {
				parameters, _ := json.Marshal(p.Parameters)
				expected, _ := json.Marshal(p.ExpectedOutcome)
				_, err := s.db.Exec(r.Context(),
					`INSERT INTO remediation_plans (id,organisation_id,finding_id,resource_id,adapter,action_type,plan_version,parameters,expected_outcome,status,expires_at,plan_hash,creator_id)
					 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'awaiting_approval',$10,$11,$12)`,
					p.ID, user.OrganisationID, p.FindingID, p.ResourceID, p.Adapter, p.ActionType, p.Version, parameters, expected, p.ExpiresAt, pHash, user.ID)
				if err != nil {
					writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to persist remediation plan.", nil)
					return
				}
			}
			writeJSON(w, r, 201, p)
			return
		}
		writeError(w, r, 404, "RESOURCE_NOT_FOUND", "Finding not found", nil)
	})
	mux.HandleFunc("/api/v1/remediation-plans", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		rows, err := s.db.Query(r.Context(),
			`SELECT p.id::text,p.finding_id::text,p.resource_id::text,p.adapter,p.action_type,p.plan_version,
			        p.parameters,p.expected_outcome,p.status,p.expires_at,COALESCE(u.email,'')
			 FROM remediation_plans p
			 LEFT JOIN users u ON u.id=p.creator_id
			 WHERE p.organisation_id=$1 ORDER BY p.created_at DESC`,
			user.OrganisationID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to list remediation plans.", nil)
			return
		}
		defer rows.Close()
		out := make([]interface{}, 0)
		for rows.Next() {
			var id, findingID, resourceID, adapter, action, status, creator string
			var version int
			var parametersJSON, expectedJSON []byte
			var expires time.Time
			if err := rows.Scan(&id, &findingID, &resourceID, &adapter, &action, &version, &parametersJSON, &expectedJSON, &status, &expires, &creator); err == nil {
				var parameters, expected interface{}
				_ = json.Unmarshal(parametersJSON, &parameters)
				_ = json.Unmarshal(expectedJSON, &expected)
				out = append(out, map[string]interface{}{"id": id, "finding_id": findingID, "resource_id": resourceID, "adapter": adapter, "action_type": action, "plan_version": version, "parameters": parameters, "expected_outcome": expected, "status": status, "expires_at": expires, "creator": creator})
			}
		}
		writeJSON(w, r, http.StatusOK, out)
	})

	mux.HandleFunc("/api/v1/executions", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		rows, err := s.db.Query(r.Context(),
			`SELECT id::text,plan_id::text,status,idempotency_key,started_at,completed_at,COALESCE(output_summary,''),COALESCE(error_summary,''),adapter
			 FROM executions WHERE organisation_id=$1 ORDER BY started_at DESC`,
			user.OrganisationID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to list executions.", nil)
			return
		}
		defer rows.Close()
		out := make([]interface{}, 0)
		for rows.Next() {
			var id, planID, status, idempotency, output, errorSummary, adapter string
			var started time.Time
			var completed *time.Time
			if err := rows.Scan(&id, &planID, &status, &idempotency, &started, &completed, &output, &errorSummary, &adapter); err == nil {
				out = append(out, map[string]interface{}{"id": id, "plan_id": planID, "status": status, "idempotency_key": idempotency, "started_at": started, "completed_at": completed, "output": output, "error_summary": errorSummary, "adapter": adapter})
			}
		}
		writeJSON(w, r, http.StatusOK, out)
	})

	mux.HandleFunc("/api/v1/remediation-plans/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 5 {
			writeError(w, r, 404, "RESOURCE_NOT_FOUND", "Plan not found", nil)
			return
		}
		pid := parts[3]
		action := parts[4]
		user, authenticated := s.requireAuth(w, r)
		if !authenticated {
			return
		}
		var p Plan
		var parametersJSON, expectedJSON []byte
		err := s.db.QueryRow(r.Context(),
			`SELECT p.finding_id::text,p.resource_id::text,p.adapter,p.action_type,p.plan_version,
			        p.parameters,p.expected_outcome,p.status,p.expires_at,COALESCE(u.email,'')
			 FROM remediation_plans p
			 LEFT JOIN users u ON u.id=p.creator_id
			 WHERE p.id=$1 AND p.organisation_id=$2`,
			pid, user.OrganisationID).Scan(&p.FindingID, &p.ResourceID, &p.Adapter, &p.ActionType,
			&p.Version, &parametersJSON, &expectedJSON, &p.Status, &p.ExpiresAt, &p.Creator)
		if err != nil {
			writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Plan not found.", nil)
			return
		}
		if action == "approve" || action == "reject" {
			if r.Method != http.MethodPost {
				writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
				return
			}
		}
		p.ID = pid
		_ = json.Unmarshal(parametersJSON, &p.Parameters)
		_ = json.Unmarshal(expectedJSON, &p.ExpectedOutcome)
		s.mu.Lock()
		s.plans[pid] = p
		s.mu.Unlock()
		if action == "approve" {
			var v struct {
				PlanVersion int    `json:"plan_version"`
				Comment     string `json:"comment"`
			}
			if !decode(w, r, &v) {
				return
			}
			if user.Role != "owner" && user.Role != "administrator" && user.Role != "approver" {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Approver role or higher is required.", nil)
				return
			}
			if p.Creator == user.Email {
				writeError(w, r, http.StatusForbidden, "SELF_APPROVAL_BLOCKED", "The plan creator cannot approve their own plan.", nil)
				return
			}
			if v.PlanVersion != p.Version {
				writeError(w, r, 409, "PLAN_CHANGED", "Plan version mismatch", nil)
				return
			}
			if time.Now().UTC().After(p.ExpiresAt) {
				writeError(w, r, http.StatusConflict, "APPROVAL_EXPIRED", "The plan has expired.", nil)
				return
			}
			if p.Status != "awaiting_approval" {
				writeError(w, r, http.StatusConflict, "PLAN_NOT_PENDING", "Only plans awaiting approval can be approved.", nil)
				return
			}
			a := Approval{Approver: user.Email, Decision: "approved", Comment: v.Comment, PlanVersion: p.Version, DecidedAt: time.Now().UTC()}
			p.Approval = &a
			p.Status = "approved"
			tx, err := s.db.Begin(r.Context())
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to record approval.", nil)
				return
			}
			defer tx.Rollback(r.Context())
			_, err = tx.Exec(r.Context(),
				`INSERT INTO approvals (plan_id,plan_version,approver_id,decision,comment,decided_at)
				 VALUES ($1,$2,$3,'approved',$4,$5)`,
				pid, p.Version, user.ID, a.Comment, a.DecidedAt)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to record approval.", nil)
				return
			}
			tag, err := tx.Exec(r.Context(),
				`UPDATE remediation_plans SET status='approved'
				 WHERE id=$1 AND organisation_id=$2 AND status='awaiting_approval' AND plan_version=$3`,
				pid, user.OrganisationID, p.Version)
			if err != nil || tag.RowsAffected() != 1 {
				writeError(w, r, http.StatusConflict, "PLAN_CHANGED", "The plan changed before approval could be recorded.", nil)
				return
			}
			if err := tx.Commit(r.Context()); err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to commit approval.", nil)
				return
			}
			s.mu.Lock()
			s.plans[pid] = p
			s.mu.Unlock()
			s.auditEvent(user.Email, "remediation.approved", "remediation_plan", pid, requestID(r), map[string]int{"plan_version": p.Version})
			writeJSON(w, r, 200, p)
			return
		}
		if action == "reject" {
			var v struct {
				PlanVersion int    `json:"plan_version"`
				Comment     string `json:"comment"`
			}
			if !decode(w, r, &v) {
				return
			}
			if user.Role != "owner" && user.Role != "administrator" && user.Role != "approver" {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Approver role or higher is required.", nil)
				return
			}
			if v.PlanVersion != p.Version {
				writeError(w, r, http.StatusConflict, "PLAN_CHANGED", "Plan version mismatch.", nil)
				return
			}
			if p.Status != "awaiting_approval" {
				writeError(w, r, http.StatusConflict, "PLAN_NOT_PENDING", "Only plans awaiting approval can be rejected.", nil)
				return
			}
			p.Status = "rejected"
			tx, err := s.db.Begin(r.Context())
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to record rejection.", nil)
				return
			}
			defer tx.Rollback(r.Context())
			_, err = tx.Exec(r.Context(),
				`INSERT INTO approvals (plan_id,plan_version,approver_id,decision,comment,decided_at)
				 VALUES ($1,$2,$3,'rejected',$4,NOW())`,
				pid, p.Version, user.ID, v.Comment)
			if err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to record rejection.", nil)
				return
			}
			tag, err := tx.Exec(r.Context(),
				`UPDATE remediation_plans SET status='rejected'
				 WHERE id=$1 AND organisation_id=$2 AND status='awaiting_approval' AND plan_version=$3`,
				pid, user.OrganisationID, p.Version)
			if err != nil || tag.RowsAffected() != 1 {
				writeError(w, r, http.StatusConflict, "PLAN_CHANGED", "The plan changed before rejection could be recorded.", nil)
				return
			}
			if err := tx.Commit(r.Context()); err != nil {
				writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to commit rejection.", nil)
				return
			}
			s.mu.Lock()
			s.plans[pid] = p
			s.mu.Unlock()
			s.auditEvent(user.Email, "remediation.rejected", "remediation_plan", pid, requestID(r), map[string]string{"comment": v.Comment})
			writeJSON(w, r, http.StatusOK, p)
			return
		}
		if action == "execute" {
			if r.Method != http.MethodPost {
				writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
				return
			}
			if user.Role != "owner" && user.Role != "administrator" && user.Role != "operator" && user.Role != "admin" {
				writeError(w, r, http.StatusForbidden, "FORBIDDEN", "Operator role or higher is required.", nil)
				return
			}
			if p.Status == "rejected" {
				writeError(w, r, http.StatusConflict, "PLAN_REJECTED", "A rejected plan cannot execute.", nil)
				return
			}
			if !p.ExpiresAt.After(time.Now().UTC()) {
				writeError(w, r, http.StatusConflict, "APPROVAL_EXPIRED", "The plan has expired.", nil)
				return
			}
			var approvalDecision, approverID, creatorID string
			var approvalVersion int
			err := s.db.QueryRow(r.Context(),
				`SELECT a.decision,a.plan_version,COALESCE(a.approver_id::text,''),COALESCE(p.creator_id::text,'')
				 FROM approvals a
				 JOIN remediation_plans p ON p.id=a.plan_id
				 WHERE a.plan_id=$1 AND p.organisation_id=$2
				 ORDER BY a.decided_at DESC LIMIT 1`,
				pid, user.OrganisationID).Scan(&approvalDecision, &approvalVersion, &approverID, &creatorID)
			if err != nil || approvalDecision != "approved" || approvalVersion != p.Version ||
				approverID == "" || creatorID == "" || approverID == creatorID {
				writeError(w, r, http.StatusConflict, "APPROVAL_REQUIRED", "A valid, separate approval is required.", nil)
				return
			}
			key := r.Header.Get("Idempotency-Key")
			if key == "" {
				writeError(w, r, http.StatusBadRequest, "INVALID_REQUEST", "Idempotency-Key header is required.", nil)
				return
			}
			if p.Adapter == "ansible" {
				execution, err := s.executeAnsibleApprovedPlan(
					r.Context(), user.OrganisationID, user.ID, pid, key, requestID(r),
				)
				switch {
				case errors.Is(err, errApprovalRequired):
					writeError(w, r, http.StatusConflict, "APPROVAL_REQUIRED", "A current separate approval is required.", nil)
				case errors.Is(err, errIdempotencyKeyConflict):
					writeError(w, r, http.StatusConflict, "IDEMPOTENCY_KEY_CONFLICT", "The idempotency key was already used for a different plan.", nil)
				case errors.Is(err, errResourceBusy):
					writeError(w, r, http.StatusConflict, "RESOURCE_BUSY", "Another remediation task is already pending for this resource.", nil)
				case errors.Is(err, errAnsiblePlanChanged):
					writeError(w, r, http.StatusConflict, "PLAN_CHANGED", "The registered playbook changed after approval. Create and approve a new plan.", nil)
				case errors.Is(err, errAdapterUnavailable):
					writeError(w, r, http.StatusServiceUnavailable, "ADAPTER_UNAVAILABLE", "The registered Ansible runtime or playbooks are unavailable.", nil)
				case errors.Is(err, pgx.ErrNoRows):
					writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Plan or target resource not found.", nil)
				case err != nil:
					writeError(w, r, http.StatusInternalServerError, "ANSIBLE_EXECUTION_ERROR", "Unable to execute the approved Ansible plan.", nil)
				default:
					writeJSON(w, r, http.StatusOK, execution)
				}
				return
			}
			execution, err := s.enqueueRemediationTask(r.Context(), user.OrganisationID, user.ID, pid, key, requestID(r))
			switch {
			case errors.Is(err, errApprovalRequired):
				writeError(w, r, http.StatusConflict, "APPROVAL_REQUIRED", "A current separate approval is required.", nil)
			case errors.Is(err, errIdempotencyKeyConflict):
				writeError(w, r, http.StatusConflict, "IDEMPOTENCY_KEY_CONFLICT", "The idempotency key was already used for a different plan.", nil)
			case errors.Is(err, errResourceBusy):
				writeError(w, r, http.StatusConflict, "RESOURCE_BUSY", "Another remediation task is already pending for this resource.", nil)
			case errors.Is(err, errAgentUnavailable):
				writeError(w, r, http.StatusConflict, "AGENT_UNAVAILABLE", "A recently active agent is required to execute this plan.", nil)
			case errors.Is(err, errAdapterUnavailable):
				writeError(w, r, http.StatusNotImplemented, "ADAPTER_UNAVAILABLE", "The selected remediation adapter is not implemented.", nil)
			case errors.Is(err, pgx.ErrNoRows):
				writeError(w, r, http.StatusNotFound, "RESOURCE_NOT_FOUND", "Plan or target resource not found.", nil)
			case err != nil:
				writeError(w, r, http.StatusInternalServerError, "EXECUTION_QUEUE_ERROR", "Unable to queue the approved remediation.", nil)
			default:
				writeJSON(w, r, http.StatusAccepted, execution)
			}
			return
		}
		writeError(w, r, 404, "RESOURCE_NOT_FOUND", "Plan action not found", nil)
	})
	mux.HandleFunc("/api/v1/audit-events", func(w http.ResponseWriter, r *http.Request) {
		user, ok := s.requireAuth(w, r)
		if !ok {
			return
		}
		if s.db != nil {
			rows, err := s.db.Query(r.Context(),
				`SELECT id::text,COALESCE(actor_id,''),action,target_type,target_id,COALESCE(correlation_id,''),metadata,created_at
				 FROM audit_events WHERE organisation_id=$1 ORDER BY created_at DESC LIMIT 500`,
				user.OrganisationID)
			if err == nil {
				out := make([]AuditEvent, 0)
				defer rows.Close()
				for rows.Next() {
					var event AuditEvent
					var metadata []byte
					if err := rows.Scan(&event.ID, &event.Actor, &event.Action, &event.TargetType, &event.TargetID, &event.CorrelationID, &metadata, &event.CreatedAt); err == nil {
						_ = json.Unmarshal(metadata, &event.Metadata)
						out = append(out, event)
					}
				}
				writeJSON(w, r, http.StatusOK, out)
				return
			}
		}
		s.mu.RLock()
		out := append([]AuditEvent(nil), s.audit...)
		s.mu.RUnlock()
		writeJSON(w, r, 200, out)
	})
	mux.HandleFunc("/api/v1/dashboard/summary", s.handleDashboardSummary)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !applyCORSHeaders(w, r, allowedOrigins) {
			return
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1/") &&
			!strings.HasPrefix(r.URL.Path, "/api/v1/health/") &&
			!strings.HasPrefix(r.URL.Path, "/api/v1/auth/") &&
			r.URL.Path != "/api/v1/agents/enroll" &&
			r.URL.Path != "/api/v1/agents/heartbeat" &&
			r.URL.Path != "/api/v1/agents/observations" &&
			r.URL.Path != "/api/v1/agents/tasks" &&
			!strings.HasPrefix(r.URL.Path, "/api/v1/agents/tasks/") {
			if _, ok := s.requireAuth(w, r); !ok {
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
	addr := ":" + os.Getenv("PORT")
	if os.Getenv("PORT") == "" {
		addr = ":8080"
	}
	log.Printf("Bricklayer API listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, handler))
}

func fmtString(v interface{}) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := json.Marshal(v)
	return string(b)
}
