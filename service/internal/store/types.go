package store

import "encoding/json"

// User mirrors the dashboard session DTO.
type User struct {
	ID        string  `json:"id"`
	Email     string  `json:"email"`
	Name      string  `json:"name"`
	Role      string  `json:"role"`
	Status    string  `json:"status"`
	LastSeen  *string `json:"lastActiveAt,omitempty"`
	CreatedAt string  `json:"createdAt"`
}

// Endpoint mirrors the dashboard host DTO (one row in the desktop app).
type Endpoint struct {
	ID            string   `json:"id"`
	Hostname      string   `json:"hostname"`
	IP            *string  `json:"ip"`
	OS            string   `json:"os"`
	OSVersion     *string  `json:"osVersion"`
	AgentVersion  string   `json:"agentVersion"`
	Group         string   `json:"group"`
	Status        string   `json:"status"`
	Health        string   `json:"health"`
	Risk          int      `json:"risk"`
	TelemetryMode string   `json:"telemetryMode"`
	Isolated      bool     `json:"isolated"`
	EnrolledAt    string   `json:"enrolledAt"`
	LastHeartbeat *string  `json:"lastHeartbeatAt,omitempty"`
	UptimeSeconds int64    `json:"uptimeSeconds"`
	CPUPct        *float32 `json:"cpuPct"`
	MemPct        *float32 `json:"memPct"`
	DiskPct       *float32 `json:"diskPct"`
}

// Event mirrors the raw telemetry DTO.
type Event struct {
	ID          int64           `json:"id"`
	EndpointID  string          `json:"endpointId"`
	Hostname    string          `json:"hostname"`
	TS          string          `json:"ts"`
	Type        string          `json:"type"`
	Label       string          `json:"label"`
	Payload     json.RawMessage `json:"payload"`
	IsSynthetic bool            `json:"isSynthetic"`
}

// EventBucket is one hour of the overview sparkline.
type EventBucket struct {
	Hour  string `json:"hour"`
	Count int64  `json:"count"`
}

// GroupCount is one row of the overview group table.
type GroupCount struct {
	Group  string `json:"group"`
	Total  int    `json:"total"`
	Online int    `json:"online"`
}

// OverviewStats mirrors /api/overview/stats.
type OverviewStats struct {
	EndpointsTotal   int            `json:"total"`
	EndpointsOnline  int            `json:"online"`
	EndpointsOffline int            `json:"offline"`
	Isolated         int            `json:"isolated"`
	AvgRisk          float64        `json:"avgRisk"`
	Events24h        int64          `json:"events24h"`
	Detections       int            `json:"detections"`
	Incidents        int            `json:"incidents"`
	ByHealth         map[string]int `json:"byHealth"`
	EventsByHour     []EventBucket  `json:"eventsByHour"`
	TopGroups        []GroupCount   `json:"topGroups"`
}
