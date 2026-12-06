package feeds

// External feed pollers (Phases 4/6): pull identity, email and cloud audit
// events from configured HTTP sources and self-ingest them into the normal
// event pipeline, where OCSF mapping, entity linking, correlation and the
// detectors treat them like any other telemetry.
//
// Sources (all optional, configured via Settings > Integrations > Feeds):
//   - authentik: IdP audit events (logins, failures)  [Phase 4 identity]
//   - mailpit:   email sink (SMTP catch-all)          [Phase 4 email]
//
// Credentials live in the settings table (DPAPI-encrypted at rest).

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"aegis/service/internal/store"
)

// Config is the stored feed configuration (settings key "feeds-config").
type Config struct {
	AuthentikURL   string `json:"authentikUrl"`   // e.g. http://localhost:9000
	AuthentikToken string `json:"authentikToken"` // API token (Bearer)
	MailpitURL     string `json:"mailpitUrl"`     // e.g. http://localhost:8025
	IntervalSec    int    `json:"intervalSec"`    // poll cadence, default 30
}

const configKey = "feeds-config"

// LoadConfig reads the feed configuration from the settings table.
func LoadConfig(ctx context.Context, db *store.DB) (Config, error) {
	var cfg Config
	raw, err := db.GetSetting(ctx, configKey)
	if err != nil {
		return cfg, err
	}
	if raw == "" {
		return cfg, nil
	}
	err = json.Unmarshal([]byte(raw), &cfg)
	return cfg, err
}

// SaveConfig persists the feed configuration.
func SaveConfig(ctx context.Context, db *store.DB, cfg Config) error {
	raw, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return db.SetSetting(ctx, configKey, string(raw))
}

// Poller runs one loop per configured feed until ctx is cancelled.
type Poller struct {
	db  *store.DB
	eps string // this endpoint's id (events self-ingest)
}

func New(db *store.DB, endpointID string) *Poller {
	return &Poller{db: db, eps: endpointID}
}

// Run blocks until ctx is cancelled, re-reading the config each tick so
// settings changes apply without a restart.
func (p *Poller) Run(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	var mu sync.Mutex // one loop; guard against overlapping polls
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		mu.Lock()
		cfg, err := LoadConfig(ctx, p.db)
		if err != nil {
			mu.Unlock()
			continue
		}
		interval := time.Duration(cfg.IntervalSec) * time.Second
		if interval < 10*time.Second {
			interval = 30 * time.Second
		}
		_ = interval
		if strings.TrimSpace(cfg.AuthentikURL) != "" && strings.TrimSpace(cfg.AuthentikToken) != "" {
			if err := p.pollAuthentik(ctx, cfg); err != nil {
				log.Printf("feeds: authentik poll: %v", err)
			}
		}
		if strings.TrimSpace(cfg.MailpitURL) != "" {
			if err := p.pollMailpit(ctx, cfg); err != nil {
				log.Printf("feeds: mailpit poll: %v", err)
			}
		}
		mu.Unlock()
	}
}

// pollAuthentik pulls new IdP events (login/login_failed/logout) created
// after the last-seen timestamp and ingests them as idp_* events.
func (p *Poller) pollAuthentik(ctx context.Context, cfg Config) error {
	type authentikEvent struct {
		PK       json.Number `json:"pk"`
		Action   string      `json:"action"`
		Created  string      `json:"created"`
		ClientIP string      `json:"client_ip"`
		User     struct {
			Username string `json:"username"`
		} `json:"user"`
		Context map[string]any `json:"context"`
	}
	base := strings.TrimRight(cfg.AuthentikURL, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		base+"/api/v3/events/events/?ordering=-created&page_size=50", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+cfg.AuthentikToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("authentik API %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	var out struct {
		Results []authentikEvent `json:"results"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return err
	}

	cursor, _ := p.db.GetSetting(ctx, "feeds-authentik-cursor")
	var newest string
	var batch []store.EventIn
	for _, ev := range out.Results {
		if ev.Created <= cursor {
			continue // oldest-first handling: cursor is the newest seen
		}
		user := ev.User.Username
		if user == "" {
			if u, ok := ev.Context["user"].(map[string]any); ok {
				if un, ok := u["username"].(string); ok {
					user = un
				}
			}
		}
		payload := map[string]any{
			"User":     user,
			"SourceIp": ev.ClientIP,
			"source":   "authentik",
			"action":   ev.Action,
		}
		eventType := "idp_event"
		switch ev.Action {
		case "login":
			eventType = "idp_login"
		case "login_failed":
			eventType = "idp_login_failed"
		case "logout":
			eventType = "idp_logout"
		}
		raw, _ := json.Marshal(payload)
		ts, _ := time.Parse(time.RFC3339, ev.Created)
		batch = append(batch, store.EventIn{
			EndpointID: p.eps,
			Type:       eventType,
			Label:      fmt.Sprintf("IdP %s by %s", ev.Action, user),
			Payload:    raw,
			TS:         &ts,
		})
		if ev.Created > newest {
			newest = ev.Created
		}
	}
	if len(batch) == 0 {
		return nil
	}
	// oldest first: the API returned -created order, flip it
	for i, j := 0, len(batch)-1; i < j; i, j = i+1, j-1 {
		batch[i], batch[j] = batch[j], batch[i]
	}
	if _, err := p.db.CreateEvents(ctx, batch, false); err != nil {
		return err
	}
	if newest != "" {
		return p.db.SetSetting(ctx, "feeds-authentik-cursor", newest)
	}
	return nil
}

// pollMailpit pulls recent messages from the SMTP sink as email_received
// events (senders' domains become domain entities for phishing correlation).
func (p *Poller) pollMailpit(ctx context.Context, cfg Config) error {
	type mail struct {
		ID      string `json:"ID"`
		From    struct {
			Address string `json:"Address"`
		} `json:"From"`
		Subject string `json:"Subject"`
		Created string `json:"Created"`
	}
	base := strings.TrimRight(cfg.MailpitURL, "/")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/messages?limit=25", nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("mailpit API %d: %s", resp.StatusCode, truncate(string(body), 200))
	}
	var out struct {
		Messages []mail `json:"messages"`
		Total    int    `json:"total"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		return err
	}
	cursor, _ := p.db.GetSetting(ctx, "feeds-mailpit-cursor")
	var newest string
	var batch []store.EventIn
	for _, m := range out.Messages {
		if m.Created <= cursor {
			continue
		}
		sender := m.From.Address
		domain := ""
		if i := strings.LastIndex(sender, "@"); i >= 0 && i+1 < len(sender) {
			domain = sender[i+1:]
		}
		payload := map[string]any{
			"From":     sender,
			"Subject":  m.Subject,
			"Domain":   domain,
			"source":   "mailpit",
		}
		raw, _ := json.Marshal(payload)
		ts, _ := time.Parse(time.RFC3339, m.Created)
		batch = append(batch, store.EventIn{
			EndpointID: p.eps,
			Type:       "email_received",
			Label:      fmt.Sprintf("email from %s: %s", sender, m.Subject),
			Payload:    raw,
			TS:         &ts,
		})
		if m.Created > newest {
			newest = m.Created
		}
	}
	if len(batch) == 0 {
		return nil
	}
	for i, j := 0, len(batch)-1; i < j; i, j = i+1, j-1 {
		batch[i], batch[j] = batch[j], batch[i]
	}
	if _, err := p.db.CreateEvents(ctx, batch, false); err != nil {
		return err
	}
	if newest != "" {
		return p.db.SetSetting(ctx, "feeds-mailpit-cursor", newest)
	}
	return nil
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
