package main

import (
	"net/http"
	"sort"
	"time"
)

type DashboardBreakdown struct {
	ID    string `json:"id,omitempty"`
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type DashboardSummary struct {
	Resources                   int                  `json:"resources"`
	OnlineResources             int                  `json:"online_resources"`
	RecentlySeenResources       int                  `json:"recently_seen_resources"`
	ActiveFindings              int                  `json:"active_findings"`
	ResourcesWithActiveFindings int                  `json:"resources_with_active_findings"`
	PendingApprovals            int                  `json:"pending_approvals"`
	Environments                int                  `json:"environments"`
	ResourcesByEnvironment      []DashboardBreakdown `json:"resources_by_environment"`
	ResourcesByOS               []DashboardBreakdown `json:"resources_by_os"`
	ResourcesByDiscoveryMethod  []DashboardBreakdown `json:"resources_by_discovery_method"`
	RecentlyDiscovered          []Resource           `json:"recently_discovered"`
}

func isDashboardActiveFinding(status string) bool {
	return status != "resolved" && status != "false_positive" && status != "accepted_risk"
}

func (s *Store) handleDashboardSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
		return
	}
	user, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	if s.db != nil {
		summary, err := s.loadDashboardSummary(r, user.OrganisationID)
		if err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to load dashboard summary.", nil)
			return
		}
		writeJSON(w, r, http.StatusOK, summary)
		return
	}
	writeJSON(w, r, http.StatusOK, s.inMemoryDashboardSummary())
}

func (s *Store) loadDashboardSummary(r *http.Request, organisationID string) (DashboardSummary, error) {
	summary := DashboardSummary{
		ResourcesByEnvironment:     make([]DashboardBreakdown, 0),
		ResourcesByOS:              make([]DashboardBreakdown, 0),
		ResourcesByDiscoveryMethod: make([]DashboardBreakdown, 0),
		RecentlyDiscovered:         make([]Resource, 0),
	}
	err := s.db.QueryRow(r.Context(),
		`SELECT count(*),
		        count(*) FILTER (WHERE status='healthy' AND COALESCE(last_discovery,created_at)>=NOW()-INTERVAL '5 minutes'),
		        count(*) FILTER (WHERE COALESCE(last_discovery,created_at)>=NOW()-INTERVAL '24 hours')
		 FROM resources WHERE organisation_id=$1`,
		organisationID).Scan(&summary.Resources, &summary.OnlineResources, &summary.RecentlySeenResources)
	if err != nil {
		return DashboardSummary{}, err
	}
	err = s.db.QueryRow(r.Context(),
		`SELECT count(*),count(DISTINCT resource_id)
		 FROM findings
		 WHERE organisation_id=$1
		   AND status NOT IN ('resolved','false_positive','accepted_risk')`,
		organisationID).Scan(&summary.ActiveFindings, &summary.ResourcesWithActiveFindings)
	if err != nil {
		return DashboardSummary{}, err
	}
	err = s.db.QueryRow(r.Context(),
		`SELECT count(*) FROM remediation_plans WHERE organisation_id=$1 AND status='awaiting_approval'`,
		organisationID).Scan(&summary.PendingApprovals)
	if err != nil {
		return DashboardSummary{}, err
	}
	err = s.db.QueryRow(r.Context(),
		`SELECT count(*) FROM environments WHERE organisation_id=$1`,
		organisationID).Scan(&summary.Environments)
	if err != nil {
		return DashboardSummary{}, err
	}

	rows, err := s.db.Query(r.Context(),
		`SELECT e.id::text,e.name,count(*)
		 FROM resources r JOIN environments e ON e.id=r.environment_id
		 WHERE r.organisation_id=$1
		 GROUP BY e.id,e.name ORDER BY count(*) DESC,e.name LIMIT 10`,
		organisationID)
	if err != nil {
		return DashboardSummary{}, err
	}
	for rows.Next() {
		var item DashboardBreakdown
		if err := rows.Scan(&item.ID, &item.Name, &item.Count); err != nil {
			rows.Close()
			return DashboardSummary{}, err
		}
		summary.ResourcesByEnvironment = append(summary.ResourcesByEnvironment, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return DashboardSummary{}, err
	}
	rows.Close()

	rows, err = s.db.Query(r.Context(),
		`SELECT COALESCE(os.value->>'name','Unknown'),count(*)
		 FROM resources r
		 LEFT JOIN LATERAL (
		   SELECT value FROM observations
		   WHERE resource_id=r.id AND observation_key='os'
		   ORDER BY observed_at DESC,ingested_at DESC LIMIT 1
		 ) os ON true
		 WHERE r.organisation_id=$1
		 GROUP BY 1 ORDER BY count(*) DESC,1 LIMIT 10`,
		organisationID)
	if err != nil {
		return DashboardSummary{}, err
	}
	for rows.Next() {
		var item DashboardBreakdown
		if err := rows.Scan(&item.Name, &item.Count); err != nil {
			rows.Close()
			return DashboardSummary{}, err
		}
		summary.ResourcesByOS = append(summary.ResourcesByOS, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return DashboardSummary{}, err
	}
	rows.Close()

	rows, err = s.db.Query(r.Context(),
		`SELECT discovery_method,count(*) FROM resources
		 WHERE organisation_id=$1
		 GROUP BY discovery_method ORDER BY count(*) DESC,discovery_method LIMIT 10`,
		organisationID)
	if err != nil {
		return DashboardSummary{}, err
	}
	for rows.Next() {
		var item DashboardBreakdown
		if err := rows.Scan(&item.Name, &item.Count); err != nil {
			rows.Close()
			return DashboardSummary{}, err
		}
		summary.ResourcesByDiscoveryMethod = append(summary.ResourcesByDiscoveryMethod, item)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return DashboardSummary{}, err
	}
	rows.Close()

	rows, err = s.db.Query(r.Context(),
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
		 WHERE r.organisation_id=$1
		 ORDER BY COALESCE(r.last_discovery,r.created_at) DESC,r.name,r.id
		 LIMIT 5`,
		organisationID)
	if err != nil {
		return DashboardSummary{}, err
	}
	for rows.Next() {
		var resource Resource
		if err := rows.Scan(
			&resource.ID, &resource.EnvironmentID, &resource.EnvironmentName, &resource.Name,
			&resource.Hostname, &resource.Address, &resource.Status, &resource.LastDiscovery,
			&resource.DiscoveryMethod, &resource.OperatingSystem, &resource.OSVersion,
		); err != nil {
			rows.Close()
			return DashboardSummary{}, err
		}
		summary.RecentlyDiscovered = append(summary.RecentlyDiscovered, resource)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return DashboardSummary{}, err
	}
	rows.Close()
	return summary, nil
}

func (s *Store) inMemoryDashboardSummary() DashboardSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()
	summary := DashboardSummary{
		Resources:                  len(s.resources),
		ResourcesByEnvironment:     make([]DashboardBreakdown, 0),
		ResourcesByOS:              make([]DashboardBreakdown, 0),
		ResourcesByDiscoveryMethod: make([]DashboardBreakdown, 0),
		RecentlyDiscovered:         make([]Resource, 0),
		Environments:               len(s.environments),
	}
	environments := make(map[string]int)
	operatingSystems := make(map[string]int)
	discoveryMethods := make(map[string]int)
	resourcesWithFindings := make(map[string]struct{})
	now := time.Now()
	for _, resource := range s.resources {
		if resource.Status == "healthy" && now.Sub(resource.LastDiscovery) <= 5*time.Minute {
			summary.OnlineResources++
		}
		if now.Sub(resource.LastDiscovery) <= 24*time.Hour {
			summary.RecentlySeenResources++
		}
		environment := resource.EnvironmentName
		if environment == "" {
			environment = "Unknown"
		}
		environments[environment]++
		operatingSystem := resource.OperatingSystem
		if operatingSystem == "" {
			operatingSystem = "Unknown"
		}
		operatingSystems[operatingSystem]++
		method := resource.DiscoveryMethod
		if method == "" {
			method = "Unknown"
		}
		discoveryMethods[method]++
		summary.RecentlyDiscovered = append(summary.RecentlyDiscovered, resource)
	}
	for _, finding := range s.findings {
		if isDashboardActiveFinding(finding.Status) {
			summary.ActiveFindings++
			resourcesWithFindings[finding.ResourceID] = struct{}{}
		}
	}
	for _, plan := range s.plans {
		if plan.Status == "awaiting_approval" {
			summary.PendingApprovals++
		}
	}
	summary.ResourcesWithActiveFindings = len(resourcesWithFindings)
	summary.ResourcesByEnvironment = sortedDashboardBreakdowns(environments, 10)
	summary.ResourcesByOS = sortedDashboardBreakdowns(operatingSystems, 10)
	summary.ResourcesByDiscoveryMethod = sortedDashboardBreakdowns(discoveryMethods, 10)
	sort.Slice(summary.RecentlyDiscovered, func(i, j int) bool {
		return summary.RecentlyDiscovered[i].LastDiscovery.After(summary.RecentlyDiscovered[j].LastDiscovery)
	})
	if len(summary.RecentlyDiscovered) > 5 {
		summary.RecentlyDiscovered = summary.RecentlyDiscovered[:5]
	}
	return summary
}

func sortedDashboardBreakdowns(counts map[string]int, limit int) []DashboardBreakdown {
	items := make([]DashboardBreakdown, 0, len(counts))
	for name, count := range counts {
		items = append(items, DashboardBreakdown{Name: name, Count: count})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Count == items[j].Count {
			return items[i].Name < items[j].Name
		}
		return items[i].Count > items[j].Count
	})
	if len(items) > limit {
		items = items[:limit]
	}
	return items
}
