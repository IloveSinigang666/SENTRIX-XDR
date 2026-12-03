// Package intel provides IOC enrichment: local feed first, then real
// provider calls when API keys are configured. Keys come from the host
// application through a resolver hook — the lab uses env vars, the desktop
// service reads keys the user entered in Settings (stored per machine).
// Without keys the response is clearly flagged simulated=true.
package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type Provider struct {
	Name    string
	EnvKey  string
	Kind    string // abuseipdb | otx | threatfox | vt
	Enabled bool   // a key is resolvable (dashboard or env)
}

// KeyResolver returns the API key for a provider's env var name.
type KeyResolver func(envKey string) (key string, ok bool)

func defaultResolver(envKey string) (string, bool) {
	k := os.Getenv(envKey)
	return k, k != ""
}

var (
	keyMu       sync.RWMutex
	keyResolver = defaultResolver
)

// SetKeyResolver installs a custom key source (desktop service: dashboard
// keys first, env fallback). Nil restores env-only resolution.
func SetKeyResolver(r KeyResolver) {
	keyMu.Lock()
	defer keyMu.Unlock()
	if r == nil {
		keyResolver = defaultResolver
		return
	}
	keyResolver = r
}

func keyFor(envKey string) (string, bool) {
	keyMu.RLock()
	defer keyMu.RUnlock()
	return keyResolver(envKey)
}

// Providers reports the enrichment providers and whether a key is resolvable
// for each (dashboard or env) — the UI's "keyed" status is derived from this.
func Providers() []Provider {
	out := []Provider{
		{Name: "AbuseIPDB", EnvKey: "ABUSEIPDB_API_KEY", Kind: "abuseipdb"},
		{Name: "Alienvault OTX", EnvKey: "OTX_API_KEY", Kind: "otx"},
		{Name: "ThreatFox", EnvKey: "THREATFOX_API_KEY", Kind: "threatfox"},
		{Name: "VirusTotal", EnvKey: "VT_API_KEY", Kind: "vt"},
	}
	for i := range out {
		_, out[i].Enabled = keyFor(out[i].EnvKey)
	}
	return out
}

type Result struct {
	Value      string   `json:"value"`
	Type       string   `json:"type"`
	Verdict    string   `json:"verdict"`
	Confidence int      `json:"confidence"`
	Sources    []string `json:"sources"`
	Context    string   `json:"context"`
	Simulated  bool     `json:"simulated"`
}

// IsIP reports whether v looks like an IPv4 address.
func IsIP(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				return false
			}
		}
	}
	return true
}

// TypeOf infers the IOC type.
func TypeOf(v string) string {
	switch {
	case IsIP(v):
		return "ip"
	case len(v) == 64:
		return "sha256"
	default:
		return "domain"
	}
}

// Enrich looks the value up locally first; keyed providers add real data.
func Enrich(ctx context.Context, localGet func(value string) (verdict string, confidence int, context string, ok bool), value string) Result {
	res := Result{Value: value, Type: TypeOf(value), Sources: []string{}, Simulated: true}
	if v, c, cx, ok := localGet(value); ok {
		res.Verdict, res.Confidence, res.Context = v, c, cx
		res.Sources = append(res.Sources, "local-feed")
	}

	client := &http.Client{Timeout: 6 * time.Second}
	for _, p := range Providers() {
		key, ok := keyFor(p.EnvKey)
		if !ok {
			continue
		}
		switch p.Kind {
		case "abuseipdb":
			if res.Type != "ip" {
				continue
			}
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.abuseipdb.com/api/v2/check?ipAddress="+value, nil)
			req.Header.Set("Key", key)
			req.Header.Set("Accept", "application/json")
			if resp, err := client.Do(req); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == 200 {
					var out struct {
						Data struct {
							AbuseConfidence int    `json:"abuseConfidenceScore"`
							CountryCode     string `json:"countryCode"`
							Reports         int    `json:"totalReports"`
						} `json:"data"`
					}
					if json.NewDecoder(resp.Body).Decode(&out) == nil {
						verdict := "clean"
						if out.Data.AbuseConfidence >= 75 {
							verdict = "malicious"
						} else if out.Data.AbuseConfidence >= 25 {
							verdict = "suspicious"
						}
						res.Verdict = verdict
						res.Confidence = out.Data.AbuseConfidence
						res.Context = fmt.Sprintf("AbuseIPDB: %d%% abuse confidence, %d reports, %s", out.Data.AbuseConfidence, out.Data.Reports, out.Data.CountryCode)
						res.Sources = append(res.Sources, "AbuseIPDB")
						res.Simulated = false
					}
				}
			}
		case "otx":
			var path string
			switch res.Type {
			case "ip":
				path = "IPv4/" + value + "/general"
			case "domain":
				path = "domain/" + value + "/general"
			default:
				continue
			}
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://otx.alienvault.com/api/v1/indicators/"+path, nil)
			req.Header.Set("X-OTX-API-KEY", key)
			if resp, err := client.Do(req); err == nil {
				defer resp.Body.Close()
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
				if resp.StatusCode == 200 {
					var out struct {
						PulseInfo struct {
							Count int `json:"count"`
						} `json:"pulse_info"`
					}
					if json.Unmarshal(body, &out) == nil {
						verdict := "clean"
						if out.PulseInfo.Count > 0 {
							verdict = "malicious"
						}
						res.Verdict = verdict
						res.Context = fmt.Sprintf("OTX: present in %d threat pulses", out.PulseInfo.Count)
						res.Sources = append(res.Sources, "OTX")
						res.Simulated = false
					}
				}
			}
		case "vt":
			var path string
			switch res.Type {
			case "ip":
				path = "ip_addresses/" + value
			case "domain":
				path = "domains/" + value
			case "sha256":
				path = "files/" + value
			default:
				continue
			}
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://www.virustotal.com/api/v3/"+path, nil)
			req.Header.Set("x-apikey", key)
			if resp, err := client.Do(req); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == 200 {
					var out struct {
						Data struct {
							Attributes struct {
								LastAnalysisStats struct {
									Malicious  int `json:"malicious"`
									Suspicious int `json:"suspicious"`
									Undetected int `json:"undetected"`
								} `json:"last_analysis_stats"`
								Reputation int `json:"reputation"`
							} `json:"attributes"`
						} `json:"data"`
					}
					if json.NewDecoder(resp.Body).Decode(&out) == nil {
						st := out.Data.Attributes.LastAnalysisStats
						verdict := "clean"
						if st.Malicious >= 3 {
							verdict = "malicious"
						} else if st.Malicious+st.Suspicious >= 1 {
							verdict = "suspicious"
						}
						res.Verdict = verdict
						res.Confidence = 100 - st.Undetected
						res.Context = fmt.Sprintf("VirusTotal: %d malicious, %d suspicious of %d engines", st.Malicious, st.Suspicious, st.Malicious+st.Suspicious+st.Undetected)
						res.Sources = append(res.Sources, "VirusTotal")
						res.Simulated = false
					}
				}
			}
		case "threatfox":
			payload := map[string]any{"query": "search_ioc", "search_term": value}
			body, _ := json.Marshal(payload)
			req, _ := http.NewRequestWithContext(ctx, "POST", "https://threatfox-api.abuse.ch/api/v1/", strings.NewReader(string(body)))
			req.Header.Set("Auth-Key", key)
			req.Header.Set("Content-Type", "application/json")
			if resp, err := client.Do(req); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode == 200 {
					var out struct {
						QueryStatus string `json:"query_status"`
						Data        []struct {
							Ioc         string `json:"ioc"`
							ThreatType  string `json:"threat_type"`
							Malware     string `json:"malware_printable"`
							Confidence  int    `json:"confidence_level"`
							FirstSeen   string `json:"first_seen_utc"`
						} `json:"data"`
					}
					if json.NewDecoder(resp.Body).Decode(&out) == nil {
						switch out.QueryStatus {
						case "ok":
							verdict := "clean"
							context := "ThreatFox: no active records"
							conf := 0
							if len(out.Data) > 0 {
								verdict = "malicious"
								conf = out.Data[0].Confidence
								mal := out.Data[0].Malware
								if mal == "" {
									mal = "unknown"
								}
								context = fmt.Sprintf("ThreatFox: active record (%s, confidence %d%%)", mal, conf)
							}
							res.Verdict = verdict
							res.Confidence = conf
							res.Context = context
							res.Sources = append(res.Sources, "ThreatFox")
							res.Simulated = false
						case "no_result":
							res.Context = "ThreatFox: no active records"
							res.Sources = append(res.Sources, "ThreatFox")
							res.Simulated = false
						}
					}
				}
			}
		}
	}

	// nothing matched anywhere: conservative simulated fan-out verdict
	if len(res.Sources) == 0 {
		res.Sources = []string{"local-feed(sim)"}
		res.Verdict = "unknown"
		res.Confidence = 0
		res.Context = "No record in the local feed and no provider keys configured — local heuristic no-match."
	}
	return res
}

// TestKey validates one provider key with a minimal real API call so the UI
// can show ✓/✗ before it is trusted. err != nil means "not usable" with the
// provider's reason.
func TestKey(ctx context.Context, kind, key string) error {
	if key == "" {
		return fmt.Errorf("empty key")
	}
	client := &http.Client{Timeout: 8 * time.Second}
	switch kind {
	case "abuseipdb":
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.abuseipdb.com/api/v2/check?ipAddress=1.1.1.1", nil)
		req.Header.Set("Key", key)
		req.Header.Set("Accept", "application/json")
		return checkHTTP(req, client)
	case "otx":
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://otx.alienvault.com/api/v1/indicators/IPv4/1.1.1.1/general", nil)
		req.Header.Set("X-OTX-API-KEY", key)
		return checkHTTP(req, client)
	case "vt":
		req, _ := http.NewRequestWithContext(ctx, "GET", "https://www.virustotal.com/api/v3/ip_addresses/1.1.1.1", nil)
		req.Header.Set("x-apikey", key)
		return checkHTTP(req, client)
	case "threatfox":
		body, _ := json.Marshal(map[string]any{"query": "search_ioc", "search_term": "1.1.1.1"})
		req, _ := http.NewRequestWithContext(ctx, "POST", "https://threatfox-api.abuse.ch/api/v1/", strings.NewReader(string(body)))
		req.Header.Set("Auth-Key", key)
		req.Header.Set("Content-Type", "application/json")
		return checkHTTP(req, client)
	default:
		return fmt.Errorf("unknown provider %q", kind)
	}
}

func checkHTTP(req *http.Request, client *http.Client) error {
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("network: %w", err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return nil
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return fmt.Errorf("key rejected (HTTP %d)%s", resp.StatusCode, bodyHint(resp))
	case resp.StatusCode == 429:
		return fmt.Errorf("key valid but rate-limited right now (HTTP 429)%s", bodyHint(resp))
	default:
		return fmt.Errorf("unexpected HTTP %d%s", resp.StatusCode, bodyHint(resp))
	}
}

// bodyHint surfaces the provider's own error detail (bounded) so failures are
// diagnosable from the UI — e.g. AbuseIPDB's "The ip address field is required."
func bodyHint(resp *http.Response) string {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	t := strings.TrimSpace(string(body))
	if t == "" {
		return ""
	}
	return ": " + t
}
