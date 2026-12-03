package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestDashboardActiveFindingStatuses(t *testing.T) {
	for _, status := range []string{"active", "acknowledged", "in_progress"} {
		if !isDashboardActiveFinding(status) {
			t.Errorf("expected %q to count as active", status)
		}
	}
	for _, status := range []string{"resolved", "false_positive", "accepted_risk"} {
		if isDashboardActiveFinding(status) {
			t.Errorf("expected %q not to count as active", status)
		}
	}
}

func TestDashboardSummaryIsOrganisationScopedAndAggregatesInventory(t *testing.T) {
	databaseURL := os.Getenv("BRICKLAYER_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set BRICKLAYER_TEST_DATABASE_URL to run the PostgreSQL dashboard integration test")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := pool.Ping(ctx); err != nil {
		t.Fatal(err)
	}

	organisationID := id("dashboard-organisation")
	userID := id("dashboard-user")
	environmentID := id("dashboard-environment")
	sessionToken := id("dashboard-session")
	email := userID + "@integration.invalid"
	if _, err := pool.Exec(ctx,
		`INSERT INTO organisations (id,name,slug) VALUES ($1,'Dashboard test',$2)`,
		organisationID, "dashboard-"+organisationID); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM organisations WHERE id=$1`, organisationID)
	if _, err := pool.Exec(ctx,
		`INSERT INTO users (id,email,password_hash,display_name) VALUES ($1,$2,'test-only','Dashboard test')`,
		userID, email); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM users WHERE id=$1`, userID)
	if _, err := pool.Exec(ctx,
		`INSERT INTO organisation_memberships (organisation_id,user_id,role) VALUES ($1,$2,'owner')`,
		organisationID, userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO sessions (user_id,organisation_id,token_hash,expires_at) VALUES ($1,$2,$3,NOW()+INTERVAL '1 hour')`,
		userID, organisationID, sessionTokenHash(sessionToken)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO environments (id,organisation_id,name,slug,environment_type) VALUES ($1,$2,'Dashboard environment',$3,'development')`,
		environmentID, organisationID, "dashboard-"+environmentID); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM environments WHERE id=$1`, environmentID)

	resourceIDs := []string{id("dashboard-resource"), id("dashboard-resource"), id("dashboard-resource")}
	resourceNames := []string{"dashboard-online", "dashboard-recent", "dashboard-old"}
	statuses := []string{"healthy", "healthy", "offline"}
	methods := []string{"agent", "agent", "ssh"}
	agesInMinutes := []int{1, 45, 26 * 60}
	operatingSystems := []string{"Ubuntu", "Ubuntu", "Debian"}
	for index := range resourceIDs {
		if _, err := pool.Exec(ctx,
			`INSERT INTO resources (id,organisation_id,environment_id,name,discovery_method,status,last_discovery)
			 VALUES ($1,$2,$3,$4,$5,$6,NOW()-($7 * INTERVAL '1 minute'))`,
			resourceIDs[index], organisationID, environmentID, resourceNames[index],
			methods[index], statuses[index], agesInMinutes[index]); err != nil {
			t.Fatal(err)
		}
	}
	defer pool.Exec(ctx, `DELETE FROM resources WHERE id=$1`, resourceIDs[0])
	defer pool.Exec(ctx, `DELETE FROM resources WHERE id=$1`, resourceIDs[1])
	defer pool.Exec(ctx, `DELETE FROM resources WHERE id=$1`, resourceIDs[2])

	findingIDs := []string{id("dashboard-finding"), id("dashboard-finding")}
	for index := range findingIDs {
		status := "active"
		if index == 1 {
			status = "acknowledged"
		}
		if _, err := pool.Exec(ctx,
			`INSERT INTO findings (id,organisation_id,resource_id,title,description,severity,status,deduplication_key,evidence,first_detected_at,last_detected_at,category)
			 VALUES ($1,$2,$3,'Dashboard test finding','Finding fixture','high',$4,$5,'{}',NOW(),NOW(),'security')`,
			findingIDs[index], organisationID, resourceIDs[index], status, findingIDs[index]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pool.Exec(ctx,
		`INSERT INTO remediation_plans (organisation_id,finding_id,resource_id,adapter,action_type,plan_version,parameters,expected_outcome,status)
		 VALUES ($1,$2,$3,'native','test.action',1,'{}','{}','awaiting_approval')`,
		organisationID, findingIDs[0], resourceIDs[0]); err != nil {
		t.Fatal(err)
	}

	for index, operatingSystem := range operatingSystems {
		value, err := json.Marshal(map[string]string{"name": operatingSystem, "version": "test"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx,
			`INSERT INTO observations (organisation_id,resource_id,observation_type,observation_key,value,source,observed_at)
			 VALUES ($1,$2,'system','os',$3,'agent',NOW())`,
			organisationID, resourceIDs[index], value); err != nil {
			t.Fatal(err)
		}
	}

	request := httptest.NewRequest(http.MethodGet, "/api/v1/dashboard/summary", nil)
	request.AddCookie(&http.Cookie{Name: "bricklayer_session", Value: sessionToken})
	response := httptest.NewRecorder()
	(&Store{db: pool}).handleDashboardSummary(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("expected dashboard summary, got %d: %s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data DashboardSummary `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	summary := envelope.Data
	if summary.Resources != 3 || summary.OnlineResources != 1 || summary.RecentlySeenResources != 2 ||
		summary.ActiveFindings != 2 || summary.ResourcesWithActiveFindings != 2 ||
		summary.PendingApprovals != 1 || summary.Environments != 1 {
		t.Fatalf("unexpected dashboard metrics: %#v", summary)
	}
	if len(summary.ResourcesByEnvironment) != 1 ||
		summary.ResourcesByEnvironment[0].Name != "Dashboard environment" ||
		summary.ResourcesByEnvironment[0].Count != 3 {
		t.Fatalf("unexpected environment breakdown: %#v", summary.ResourcesByEnvironment)
	}
	if len(summary.ResourcesByOS) != 2 || summary.ResourcesByOS[0].Name != "Ubuntu" ||
		summary.ResourcesByOS[0].Count != 2 {
		t.Fatalf("unexpected operating-system breakdown: %#v", summary.ResourcesByOS)
	}
	if len(summary.ResourcesByDiscoveryMethod) != 2 || summary.ResourcesByDiscoveryMethod[0].Name != "agent" ||
		summary.ResourcesByDiscoveryMethod[0].Count != 2 {
		t.Fatalf("unexpected discovery-method breakdown: %#v", summary.ResourcesByDiscoveryMethod)
	}
	if len(summary.RecentlyDiscovered) != 3 || summary.RecentlyDiscovered[0].ID != resourceIDs[0] {
		t.Fatalf("recent resources were not sorted by last discovery: %#v", summary.RecentlyDiscovered)
	}
}
