// Package intel provides IOC enrichment: local feed first, then real
// provider calls when API keys are configured via the environment. Without
// keys the response is clearly flagged simulated=true (locked lab decision).
package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type Provider struct {
	Name    string
	EnvKey  string
	Kind    string // abuseipdb | otx
	Enabled bool
}

func Providers() []Provider {
	return []Provider{
		{Name: "AbuseIPDB", EnvKey: "ABUSEIPDB_API_KEY", Kind: "abuseipdb", Enabled: os.Getenv("ABUSEIPDB_API_KEY") != ""},
		{Name: "Alienvault OTX", EnvKey: "OTX_API_KEY", Kind: "otx", Enabled: os.Getenv("OTX_API_KEY") != ""},
		{Name: "ThreatFox", EnvKey: "THREATFOX_API_KEY", Kind: "threatfox", Enabled: os.Getenv("THREATFOX_API_KEY") != ""},
		{Name: "VirusTotal", EnvKey: "VT_API_KEY", Kind: "vt", Enabled: os.Getenv("VT_API_KEY") != ""},
	}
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

	client := &http.Client{Timeout: 4 * time.Second}
	for _, p := range Providers() {
		if !p.Enabled {
			continue
		}
		switch p.Kind {
		case "abuseipdb":
			if res.Type != "ip" {
				continue
			}
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.abuseipdb.com/api/v2/check?ip="+value, nil)
			req.Header.Set("Key", os.Getenv("ABUSEIPDB_API_KEY"))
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
			req, _ := http.NewRequestWithContext(ctx, "GET", "https://otx.alienvaultotx.com/api/v1/indicators/"+path, nil)
			req.Header.Set("X-OTX-API-KEY", os.Getenv("OTX_API_KEY"))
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
