package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestParseResourceListQuery(t *testing.T) {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/resources", nil)
	query, err := parseResourceListQuery(request)
	if err != nil {
		t.Fatal(err)
	}
	if query.Page != 1 || query.PageSize != defaultResourcePageSize {
		t.Fatalf("unexpected defaults: %#v", query)
	}

	request = httptest.NewRequest(http.MethodGet,
		"/api/v1/resources?page=3&page_size=100&search=server&status=healthy&environment_id=00000000-0000-0000-0000-000000000002",
		nil)
	query, err = parseResourceListQuery(request)
	if err != nil {
		t.Fatal(err)
	}
	if query.Page != 3 || query.PageSize != 100 || query.Search != "server" ||
		query.Status != "healthy" || query.EnvironmentID != "00000000-0000-0000-0000-000000000002" {
		t.Fatalf("query parameters were not parsed: %#v", query)
	}

	for _, target := range []string{
		"/api/v1/resources?page=0",
		"/api/v1/resources?page_size=101",
		"/api/v1/resources?environment_id=not-a-uuid",
		"/api/v1/resources?search=" + strings.Repeat("a", 101),
	} {
		if _, err := parseResourceListQuery(httptest.NewRequest(http.MethodGet, target, nil)); err == nil {
			t.Errorf("expected invalid resource query to be rejected: %q", target)
		}
	}
}

func TestResourceListSearchAndPagination(t *testing.T) {
	databaseURL := os.Getenv("BRICKLAYER_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set BRICKLAYER_TEST_DATABASE_URL to run the PostgreSQL inventory integration test")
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

	organisationID := "00000000-0000-0000-0000-000000000001"
	userID := id("inventory-user")
	email := userID + "@integration.invalid"
	sessionToken := id("inventory-session")
	environmentID := id("inventory-environment")
	_, err = pool.Exec(ctx,
		`INSERT INTO users (id,email,password_hash,display_name) VALUES ($1,$2,'test-only','Inventory test')`,
		userID, email)
	if err != nil {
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
		`INSERT INTO environments (id,organisation_id,name,slug,environment_type) VALUES ($1,$2,'Inventory test',$3,'development')`,
		environmentID, organisationID, "inventory-"+environmentID); err != nil {
		t.Fatal(err)
	}
	defer pool.Exec(ctx, `DELETE FROM environments WHERE id=$1`, environmentID)

	resourceIDs := []string{id("inventory-resource"), id("inventory-resource")}
	for index, name := range []string{"inventory-alpha", "inventory-beta"} {
		status := "healthy"
		if index == 1 {
			status = "stale"
		}
		if _, err := pool.Exec(ctx,
			`INSERT INTO resources (id,organisation_id,environment_id,name,hostname,primary_ip,discovery_method,status,last_discovery)
			 VALUES ($1,$2,$3,$4,$4,'192.0.2.10','agent',$5,NOW()-($6 * INTERVAL '1 hour'))`,
			resourceIDs[index], organisationID, environmentID, name, status, index+1); err != nil {
			t.Fatal(err)
		}
	}
	defer pool.Exec(ctx, `DELETE FROM resources WHERE id=$1`, resourceIDs[0])
	defer pool.Exec(ctx, `DELETE FROM resources WHERE id=$1`, resourceIDs[1])
	if _, err := pool.Exec(ctx,
		`INSERT INTO observations (organisation_id,resource_id,observation_type,observation_key,value,source,observed_at)
		 VALUES ($1,$2,'system','os','{"name":"Ubuntu","version":"24.04"}'::jsonb,'agent',NOW())`,
		organisationID, resourceIDs[1]); err != nil {
		t.Fatal(err)
	}

	store := &Store{db: pool}
	request := httptest.NewRequest(http.MethodGet,
		"/api/v1/resources?page=2&page_size=1&search=INVENTORY&environment_id="+environmentID, nil)
	request.AddCookie(&http.Cookie{Name: "bricklayer_session", Value: sessionToken})
	response := httptest.NewRecorder()
	store.handleResources(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("expected resource page, got %d: %s", response.Code, response.Body.String())
	}
	var envelope struct {
		Data ResourcePage `json:"data"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Data.Total != 2 || envelope.Data.Page != 2 || envelope.Data.PageSize != 1 ||
		len(envelope.Data.Items) != 1 || envelope.Data.Items[0].Name != "inventory-beta" {
		t.Fatalf("unexpected paginated inventory response: %#v", envelope.Data)
	}
	resource := envelope.Data.Items[0]
	if resource.EnvironmentName != "Inventory test" || resource.OperatingSystem != "Ubuntu" ||
		resource.OSVersion != "24.04" || resource.DiscoveryMethod != "agent" {
		t.Fatalf("resource summary omitted inventory details: %#v", resource)
	}

	request = httptest.NewRequest(http.MethodGet,
		"/api/v1/resources?search=inventory&status=healthy&environment_id="+environmentID, nil)
	request.AddCookie(&http.Cookie{Name: "bricklayer_session", Value: sessionToken})
	response = httptest.NewRecorder()
	store.handleResources(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("expected filtered inventory, got %d: %s", response.Code, response.Body.String())
	}
	if err := json.Unmarshal(response.Body.Bytes(), &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Data.Total != 1 || len(envelope.Data.Items) != 1 || envelope.Data.Items[0].Name != "inventory-alpha" {
		t.Fatalf("status filter did not scope the inventory page: %#v", envelope.Data)
	}
}
