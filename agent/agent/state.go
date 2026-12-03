package agent

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// State persists enrollment + per-channel bookmarks between agent runs.
type State struct {
	EndpointID string            `json:"endpointId"`
	AgentToken string            `json:"agentToken"`
	Hostname   string            `json:"hostname"`
	Bookmarks  map[string]uint64 `json:"bookmarks"`
}

func StatePath() (string, error) {
	base := os.Getenv("LOCALAPPDATA")
	if base == "" {
		return "", errors.New("LOCALAPPDATA not set")
	}
	dir := filepath.Join(base, "AegisEDR")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	return filepath.Join(dir, "agent-state.json"), nil
}

func LoadState(path string) (*State, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, err
	}
	if s.Bookmarks == nil {
		s.Bookmarks = map[string]uint64{}
	}
	return &s, nil
}

func (s *State) Save(path string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}
