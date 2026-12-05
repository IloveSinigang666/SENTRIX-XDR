package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// Live check: the embedded-signer extraction must name real vendor binaries.
// Uses whatever signed apps exist on the dev machine; skips when absent.
func TestEmbeddedSignerLive(t *testing.T) {
	candidates := []string{}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates,
			filepath.Join(home, `AppData\Roaming\Spotify\Spotify.exe`),
			filepath.Join(home, `AppData\Local\BraveSoftware\Brave-Browser\Application\brave.exe`),
		)
	}
	candidates = append(candidates,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Windows\System32\cmd.exe`, // catalog-signed: expect "" (no embedded sig)
	)
	named := 0
	for _, p := range candidates {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		name := EmbeddedSigner(p)
		t.Logf("%s -> %q", filepath.Base(p), name)
		if filepath.Base(p) == "cmd.exe" {
			if name != "" {
				t.Errorf("catalog-signed cmd.exe should have no embedded signer, got %q", name)
			}
			continue
		}
		// vendor leaf certs must surface, never a CA intermediate
		if name == "" || contains(name, "DigiCert") {
			t.Errorf("expected the vendor leaf CN for %s, got %q", filepath.Base(p), name)
		}
		named++
	}
	if named == 0 {
		t.Skip("no vendor-signed binaries found on this machine to verify against")
	}
}

func contains(s, sub string) bool {
	return len(sub) > 0 && len(s) >= len(sub) && indexOf(s, sub) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
