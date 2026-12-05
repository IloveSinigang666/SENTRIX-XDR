// Package detect evaluates rules and IOCs against the event stream and
// maintains detections + endpoint risk scores. It runs on a ticker inside
// the API/service process; the SQL lives in the store layer behind
// EngineStore, so the identical engine drives Postgres (lab) and SQLite
// (desktop service).
package detect

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"
)

type RuleSpec struct {
	Match     *Match     `json:"match,omitempty"`
	Threshold *Threshold `json:"threshold,omitempty"`
}

// Match.Value accepts both JSON strings and numbers - some seeded rules use
// numeric event IDs; comparisons always use the string form.
type Match struct {
	Type  string     `json:"type"`
	Field string     `json:"field"`
	Op    string     `json:"op"` // eq | contains | in_iocs
	Value FlexString `json:"value"`
}

type FlexString string

func (f *FlexString) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) >= 1 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		*f = FlexString(s)
		return nil
	}
	if len(b) >= 1 && (b[0] == '-' || (b[0] >= '0' && b[0] <= '9')) {
		*f = FlexString(b)
		return nil
	}
	return fmt.Errorf("match.value must be a string or number, got %s", b)
}

type Threshold struct {
	Count         int    `json:"count"`
	WindowMinutes int    `json:"windowMinutes"`
	GroupBy       string `json:"groupBy"` // endpoint_id (only grouping for now)
}

/* ---------------- store surface ---------------- */

// RuleRow is one enabled rule to evaluate.
type RuleRow struct {
	ID   string
	Sev  string
	Mitre string
	Name string
	Spec []byte
}

// EventHit is one matching event.
type EventHit struct {
	EndpointID string
	TS         time.Time
	Type       string
	Payload    []byte
}

// EndpointCount is one (endpoint, count) aggregate row.
type EndpointCount struct {
	EndpointID string
	Count      int64
}

// IocHit is one net_connect event that touched a listed IOC address.
type IocHit struct {
	EndpointID string
	Value      string
	Verdict    string
	Confidence int
	TS         time.Time
	Payload    []byte
}

// MatchQuery parameterises the event-match lookup.
type MatchQuery struct {
	Type      string // event type to scan
	Field     string // payload field
	Op        string // eq | contains | in_iocs
	Value     string // comparison value (IOC type for in_iocs)
	Watermark time.Time
	RuleID    string
	Limit     int
}

// ThresholdQuery parameterises the burst lookup.
type ThresholdQuery struct {
	RuleID string
	Since  time.Time
	Count  int
	Limit  int
}

// DetectionInsert is one new detection.
type DetectionInsert struct {
	RuleID      *string // nil for IOC matches
	EndpointID  string
	Subject     string // instance scope for dedup (e.g. the pid); "" = endpoint-wide
	Sev         string
	Confidence  int
	Title       string
	Description string
	Evidence    []byte
	Mitre       string
}

// EngineStore is the persistence surface of the engine.
type EngineStore interface {
	MaxEventTS(ctx context.Context) (*time.Time, error)
	EnabledRules(ctx context.Context) ([]RuleRow, error)
	MatchEvents(ctx context.Context, q MatchQuery) ([]EventHit, error)
	ThresholdBursts(ctx context.Context, q ThresholdQuery) ([]EndpointCount, error)
	IocNetHits(ctx context.Context, watermark time.Time) ([]IocHit, error)
	IocDomainHits(ctx context.Context, watermark time.Time) ([]IocHit, error)
	RecentEventsByTypes(ctx context.Context, types []string, since time.Time, limit int) ([]EventHit, error)
	Exclusions(ctx context.Context) ([]Exclusion, error)
	LearnPublisher(ctx context.Context, publisher, image string) error
	TrustedPublishers(ctx context.Context) (map[string][]string, error)
	HasOpenDetection(ctx context.Context, ruleID, endpointID, subject string) (bool, error)
	DetectionDetailByID(ctx context.Context, id string) (DetectionDetail, error)
	InsertDetection(ctx context.Context, d DetectionInsert) (string, error)
	BumpRuleHits(ctx context.Context, ruleID string) error
	RescoreRisk(ctx context.Context) error
	CorrelateDetections(ctx context.Context) (created, joined int, err error)
	CorrelateEntities(ctx context.Context) (created, joined int, err error)
	NotifyWebhooks(ctx context.Context, kind string, payload any)
}

/* ---------------- engine ---------------- */

type Engine struct {
	st        EngineStore
	watermark time.Time
	fired     []map[string]any

	// poke wakes the ticker loop early (run-on-ingest).
	poke chan struct{}
}

func New(st EngineStore) *Engine {
	return &Engine{st: st, watermark: time.Now().Add(-5 * time.Minute), poke: make(chan struct{}, 1)}
}

// Poke asks for an immediate evaluation (run-on-ingest); never blocks.
func (e *Engine) Poke() {
	select {
	case e.poke <- struct{}{}:
	default:
	}
}

// RunOnce evaluates all enabled rules against events since the watermark.
func (e *Engine) RunOnce(ctx context.Context) error {
	maxTS, err := e.st.MaxEventTS(ctx)
	if err != nil {
		return err
	}

	rules, err := e.st.EnabledRules(ctx)
	if err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	if err := e.matchRules(ctx, rules); err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	if err := e.behavioral(ctx, rules); err != nil {
		return fmt.Errorf("behavioral: %w", err)
	}
	if err := e.matchIocs(ctx); err != nil {
		return err
	}
	if err := e.matchIocDomains(ctx); err != nil {
		return fmt.Errorf("iocs: %w", err)
	}
	if created, joined, err := e.st.CorrelateDetections(ctx); err != nil {
		return fmt.Errorf("correlate: %w", err)
	} else if created > 0 || joined > 0 {
		log.Printf("detect: correlation created %d, joined %d incident(s)", created, joined)
	}
	if created, joined, err := e.st.CorrelateEntities(ctx); err != nil {
		return fmt.Errorf("entity correlate: %w", err)
	} else if created > 0 || joined > 0 {
		log.Printf("detect: entity correlation created %d, joined %d incident(s)", created, joined)
	}
	e.flushWebhooks(ctx)
	if err := e.st.RescoreRisk(ctx); err != nil {
		return fmt.Errorf("rescore: %w", err)
	}

	if maxTS != nil && maxTS.After(e.watermark) {
		e.watermark = *maxTS
	}
	return nil
}

// Start launches the evaluation loop until ctx is cancelled: every interval,
// or immediately when poked.
func (e *Engine) Start(ctx context.Context, every time.Duration) {
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			case <-e.poke:
			}
			if err := e.RunOnce(ctx); err != nil {
				log.Printf("detect: %v", err)
			}
		}
	}()
}

// DetectionDetail is the enriched detection view flushWebhooks needs to
// build the SOAR-shaped webhook envelope (defined here to avoid a detect ->
// store import cycle; stores adapt their full DTOs to it).
type DetectionDetail struct {
	ID          string
	Title       string
	Description string
	Sev         string
	Confidence  int
	Mitre       string
	TS          string
	Hostname    string
	Status      string
	Evidence    string
}

// flushWebhooks delivers enriched detection payloads to every active webhook
// (optional integration, off by default). Each entry is shaped for the SOAR
// normalizer: id -> sourceRef (its dedupe key), sev, mitre, hostname (asset),
// and the raw evidence (deep-scanned into indicators by the receiver).
func (e *Engine) flushWebhooks(ctx context.Context) {
	if len(e.fired) == 0 {
		return
	}
	envelope := make([]map[string]any, 0, len(e.fired))
	for _, f := range e.fired {
		id, _ := f["id"].(string)
		if id == "" {
			envelope = append(envelope, f)
			continue
		}
		det, err := e.st.DetectionDetailByID(ctx, id)
		if err != nil {
			envelope = append(envelope, f) // fall back to the thin entry
			continue
		}
		envelope = append(envelope, map[string]any{
			"id":          det.ID,
			"title":       det.Title,
			"description": det.Description,
			"sev":         det.Sev,
			"confidence":  det.Confidence,
			"mitre":       det.Mitre,
			"timestamp":   det.TS,
			"hostname":    det.Hostname,
			"status":      det.Status,
			"evidence":    json.RawMessage(det.Evidence),
		})
	}
	e.st.NotifyWebhooks(ctx, "detections", envelope)
	e.fired = nil
}

// matchRules fires event-match and threshold rules.
func (e *Engine) matchRules(ctx context.Context, rules []RuleRow) error {
	for _, r := range rules {
		var spec RuleSpec
		if err := json.Unmarshal(r.Spec, &spec); err != nil {
			log.Printf("detect: rule %s bad spec: %v", r.Name, err)
			continue
		}
		if spec.Match != nil {
			if err := e.fireMatchRule(ctx, r.ID, r.Name, r.Sev, r.Mitre, spec.Match); err != nil {
				return err
			}
		}
		if spec.Threshold != nil {
			if err := e.fireThresholdRule(ctx, r.ID, r.Name, r.Sev, r.Mitre, spec.Threshold); err != nil {
				return err
			}
		}
	}
	return nil
}

// fireMatchRule: any new matching event on an endpoint -> one open detection
// per (rule, endpoint) with evidence sample.
func (e *Engine) fireMatchRule(ctx context.Context, ruleID, name, sev, mitre string, m *Match) error {
	hits, err := e.st.MatchEvents(ctx, MatchQuery{
		Type:      m.Type,
		Field:     m.Field,
		Op:        m.Op,
		Value:     string(m.Value),
		Watermark: e.watermark,
		RuleID:    ruleID,
		Limit:     20,
	})
	if err != nil {
		return err
	}
	for _, h := range hits {
		evidence, _ := json.Marshal([]json.RawMessage{json.RawMessage(h.Payload)})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      &ruleID,
			EndpointID:  h.EndpointID,
			Sev:         sev,
			Confidence:  75,
			Title:       name,
			Description: "Matched rule " + name + " at " + h.TS.UTC().Format(time.RFC3339),
			Evidence:    evidence,
			Mitre:       mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, ruleID); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": name, "endpoint": h.EndpointID, "sev": sev})
		log.Printf("detect: %s fired on %s (%s)", name, h.EndpointID, sev)
	}
	return nil
}

// fireThresholdRule: group_by endpoint over a window; breach -> detection.
func (e *Engine) fireThresholdRule(ctx context.Context, ruleID, name, sev, mitre string, t *Threshold) error {
	if t.Count <= 0 || t.WindowMinutes <= 0 {
		return nil
	}
	since := time.Now().Add(-time.Duration(t.WindowMinutes) * time.Minute)
	hits, err := e.st.ThresholdBursts(ctx, ThresholdQuery{
		RuleID: ruleID,
		Since:  since,
		Count:  t.Count,
		Limit:  20,
	})
	if err != nil {
		return err
	}
	for _, h := range hits {
		evidence, _ := json.Marshal(map[string]any{
			"eventsInWindow": h.Count,
			"windowMinutes":  t.WindowMinutes,
			"threshold":      t.Count,
		})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			RuleID:      &ruleID,
			EndpointID:  h.EndpointID,
			Sev:         sev,
			Confidence:  65,
			Title:       name,
			Description: fmt.Sprintf("%d events in %d minutes (threshold %d)", h.Count, t.WindowMinutes, t.Count),
			Evidence:    evidence,
			Mitre:       mitre,
		})
		if err != nil {
			return err
		}
		if err := e.st.BumpRuleHits(ctx, ruleID); err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": name, "endpoint": h.EndpointID, "sev": sev})
		log.Printf("detect: %s fired on %s (%s)", name, h.EndpointID, sev)
	}
	return nil
}

// matchIocs: standalone IOC sweep across recent net_connect events (covers
// IOCs added after the connection rules were created).
func (e *Engine) matchIocs(ctx context.Context) error {
	hits, err := e.st.IocNetHits(ctx, e.watermark)
	if err != nil {
		return err
	}
	for _, h := range hits {
		evidence, _ := json.Marshal([]map[string]any{{
			"ioc":     h.Value,
			"verdict": h.Verdict,
			"event":   json.RawMessage(h.Payload),
		}})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			EndpointID:  h.EndpointID,
			Sev:         "critical",
			Confidence:  h.Confidence,
			Title:       "IOC match: outbound connection",
			Description: "Contacted " + h.Value + " (verdict " + h.Verdict + ")",
			Evidence:    evidence,
			Mitre:       "T1071.001",
		})
		if err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": "IOC match: outbound connection", "endpoint": h.EndpointID, "sev": "critical"})
		log.Printf("detect: IOC %s contacted by %s", h.Value, h.EndpointID)
	}
	return nil
}

// matchIocDomains: DNS queries against domain-kind IOCs (F6). A resolved or
// queried domain on the IOC list is beaconing regardless of what the
// connection looked like afterwards.
func (e *Engine) matchIocDomains(ctx context.Context) error {
	hits, err := e.st.IocDomainHits(ctx, e.watermark)
	if err != nil {
		return err
	}
	for _, h := range hits {
		evidence, _ := json.Marshal([]map[string]any{{
			"ioc":     h.Value,
			"verdict": h.Verdict,
			"event":   json.RawMessage(h.Payload),
		}})
		detID, err := e.st.InsertDetection(ctx, DetectionInsert{
			EndpointID:  h.EndpointID,
			Sev:         "critical",
			Confidence:  h.Confidence,
			Title:       "IOC match: DNS query",
			Description: "Queried " + h.Value + " (verdict " + h.Verdict + ")",
			Evidence:    evidence,
			Mitre:       "T1071",
		})
		if err != nil {
			return err
		}
		e.fired = append(e.fired, map[string]any{"id": detID, "title": "IOC match: DNS query", "endpoint": h.EndpointID, "sev": "critical"})
		log.Printf("detect: IOC domain %s queried by %s", h.Value, h.EndpointID)
	}
	return nil
}
