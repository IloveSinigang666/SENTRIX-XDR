package detect

import (
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// SigmaDoc models the pragmatic Sigma subset the importer understands:
// title, level, tags (attack.Txxxx), logsource.service, and a detection
// section with ONE named selection (map) and condition: selection.
type SigmaDoc struct {
	Title     string `yaml:"title"`
	Level     string `yaml:"level"`
	Tags      []string `yaml:"tags"`
	Logsource struct {
		Service  string `yaml:"service"`
		Product  string `yaml:"product"`
		Category string `yaml:"category"`
	} `yaml:"logsource"`
	Detection struct {
		Selection map[string]any `yaml:"selection"`
		Condition string         `yaml:"condition"`
	} `yaml:"detection"`
}

// SigmaToRule converts the supported Sigma subset into a rule spec + metadata.
// Anything outside the subset is surfaced as an error listing the reason.
func SigmaToRule(content string) (name string, severity, mitre string, specJSON string, err error) {
	var doc SigmaDoc
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return "", "", "", "", fmt.Errorf("invalid YAML: %w", err)
	}
	if doc.Title == "" {
		return "", "", "", "", fmt.Errorf("sigma: missing title")
	}
	if doc.Detection.Condition != "" && !strings.HasPrefix(doc.Detection.Condition, "selection") {
		return "", "", "", "", fmt.Errorf("sigma: unsupported condition %q (only 'selection' is supported)", doc.Detection.Condition)
	}
	if len(doc.Detection.Selection) == 0 {
		return "", "", "", "", fmt.Errorf("sigma: detection.selection is required")
	}

	severity = "medium"
	switch strings.ToLower(doc.Level) {
	case "low":
		severity = "low"
	case "medium":
		severity = "medium"
	case "high":
		severity = "high"
	case "critical":
		severity = "critical"
	}

	mitre = "none"
	for _, t := range doc.Tags {
		if len(t) >= 6 && strings.HasPrefix(strings.ToLower(t), "attack.t") {
			mitre = strings.ToUpper(strings.TrimPrefix(t, "attack."))
			break
		}
	}

	matchType := mapService(doc.Logsource.Service, doc.Logsource.Category)

	// find the first mappable selection key
	var m *Match
	for key, raw := range doc.Detection.Selection {
		field, op, wantIOCType := parseSelKey(key)
		if op == "" {
			continue
		}
		value := fmt.Sprintf("%v", raw)
		if field == "EventID" {
			if _, cerr := strconv.Atoi(value); cerr != nil {
				continue
			}
		}
		m = &Match{Type: matchType, Field: field, Op: op, Value: FlexString(value)}
		if wantIOCType != "" {
			m.Value = FlexString(wantIOCType)
		}
		break
	}
	if m == nil {
		return "", "", "", "", fmt.Errorf("sigma: no supported selection modifier (use EventID, Field|contains or Field|in_iocs)")
	}

	spec := RuleSpec{Match: m}
	b, err := jsonMarshal(spec)
	if err != nil {
		return "", "", "", "", err
	}
	return doc.Title, severity, mitre, string(b), nil
}

// parseSelKey maps "Field", "Field|contains", "Field|in_iocs" ...
func parseSelKey(key string) (field, op, iocType string) {
	parts := strings.Split(key, "|")
	field = strings.TrimSpace(parts[0])
	op = "eq"
	for _, mod := range parts[1:] {
		switch strings.TrimSpace(strings.ToLower(mod)) {
		case "contains":
			op = "contains"
		case "in_iocs":
			op = "in_iocs"
			iocType = "ip" // default unless the value names another IOC type
		}
	}
	if field == "EventID" {
		field = "eventId"
	}
	return field, op, iocType
}

func mapService(service, category string) string {
	switch strings.ToLower(service) {
	case "security":
		return "security_event"
	case "system":
		return "system_event"
	case "application":
		return "app_event"
	case "sysmon":
		return "process_create"
	}
	switch strings.ToLower(category) {
	case "process_creation":
		return "process_create"
	case "network_connection":
		return "net_connect"
	case "file_event":
		return "file_write"
	}
	return "system_event"
}
