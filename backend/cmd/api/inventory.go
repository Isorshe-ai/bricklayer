package main

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"
)

const (
	defaultResourcePageSize = 25
	maxResourcePageSize     = 100
	maxResourcePage         = 1_000_000
)

type ResourcePage struct {
	Items    []Resource `json:"items"`
	Total    int        `json:"total"`
	Page     int        `json:"page"`
	PageSize int        `json:"page_size"`
}

type resourceListQuery struct {
	Page          int
	PageSize      int
	Search        string
	EnvironmentID string
	Status        string
}

func parseResourceListQuery(r *http.Request) (resourceListQuery, error) {
	query := r.URL.Query()
	parsed := resourceListQuery{
		Page:     1,
		PageSize: defaultResourcePageSize,
		Search:   strings.TrimSpace(query.Get("search")),
		Status:   strings.TrimSpace(query.Get("status")),
	}
	if page := query.Get("page"); page != "" {
		value, err := strconv.Atoi(page)
		if err != nil || value < 1 || value > maxResourcePage {
			return resourceListQuery{}, errors.New("invalid page")
		}
		parsed.Page = value
	}
	if pageSize := query.Get("page_size"); pageSize != "" {
		value, err := strconv.Atoi(pageSize)
		if err != nil || value < 1 || value > maxResourcePageSize {
			return resourceListQuery{}, errors.New("invalid page size")
		}
		parsed.PageSize = value
	}
	if len(parsed.Search) > 100 {
		return resourceListQuery{}, errors.New("search is too long")
	}
	if len(parsed.Status) > 32 {
		return resourceListQuery{}, errors.New("status filter is too long")
	}
	parsed.EnvironmentID = strings.TrimSpace(query.Get("environment_id"))
	if parsed.EnvironmentID != "" && !validUUID(parsed.EnvironmentID) {
		return resourceListQuery{}, errors.New("invalid environment ID")
	}
	return parsed, nil
}

func (s *Store) handleResources(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed.", nil)
		return
	}
	user, ok := s.requireAuth(w, r)
	if !ok {
		return
	}
	query, err := parseResourceListQuery(r)
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "INVALID_RESOURCE_QUERY", "Resource search, filters, or pagination are invalid.", nil)
		return
	}
	offset := (query.Page - 1) * query.PageSize
	if s.db == nil {
		s.writeInMemoryResources(w, r, query, offset)
		return
	}

	const filters = `r.organisation_id=$1
		AND ($2='' OR r.environment_id::text=$2)
		AND ($3='' OR r.status=$3)
		AND ($4='' OR strpos(lower(concat_ws(' ',r.name,r.hostname,r.primary_ip)),lower($4))>0)`
	args := []interface{}{user.OrganisationID, query.EnvironmentID, query.Status, query.Search}
	var total int
	if err := s.db.QueryRow(r.Context(),
		`SELECT count(*) FROM resources r WHERE `+filters, args...).Scan(&total); err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to count resources.", nil)
		return
	}
	rows, err := s.db.Query(r.Context(),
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
		 WHERE `+filters+`
		 ORDER BY COALESCE(r.last_discovery,r.created_at) DESC,r.name,r.id
		 LIMIT $5 OFFSET $6`,
		append(args, query.PageSize, offset)...)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to list resources.", nil)
		return
	}
	defer rows.Close()
	items := make([]Resource, 0)
	for rows.Next() {
		var resource Resource
		if err := rows.Scan(
			&resource.ID, &resource.EnvironmentID, &resource.EnvironmentName, &resource.Name,
			&resource.Hostname, &resource.Address, &resource.Status, &resource.LastDiscovery,
			&resource.DiscoveryMethod, &resource.OperatingSystem, &resource.OSVersion,
		); err != nil {
			writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to read resources.", nil)
			return
		}
		items = append(items, resource)
	}
	if err := rows.Err(); err != nil {
		writeError(w, r, http.StatusInternalServerError, "DATABASE_ERROR", "Unable to read resources.", nil)
		return
	}
	writeJSON(w, r, http.StatusOK, ResourcePage{Items: items, Total: total, Page: query.Page, PageSize: query.PageSize})
}

func (s *Store) writeInMemoryResources(w http.ResponseWriter, r *http.Request, query resourceListQuery, offset int) {
	s.mu.RLock()
	items := make([]Resource, 0, len(s.resources))
	for _, resource := range s.resources {
		if query.EnvironmentID != "" && resource.EnvironmentID != query.EnvironmentID {
			continue
		}
		if query.Status != "" && resource.Status != query.Status {
			continue
		}
		searchable := strings.ToLower(strings.Join([]string{resource.Name, resource.Hostname, resource.Address}, " "))
		if query.Search != "" && !strings.Contains(searchable, strings.ToLower(query.Search)) {
			continue
		}
		items = append(items, resource)
	}
	s.mu.RUnlock()
	sort.Slice(items, func(i, j int) bool {
		if items[i].LastDiscovery.Equal(items[j].LastDiscovery) {
			return items[i].Name < items[j].Name
		}
		return items[i].LastDiscovery.After(items[j].LastDiscovery)
	})
	total := len(items)
	if offset > total {
		offset = total
	}
	end := offset + query.PageSize
	if end > total {
		end = total
	}
	items = items[offset:end]
	writeJSON(w, r, http.StatusOK, ResourcePage{Items: items, Total: total, Page: query.Page, PageSize: query.PageSize})
}
