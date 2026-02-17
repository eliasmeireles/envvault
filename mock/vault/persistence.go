package vault

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"github.com/eliasmeireles/envvault"
)

const (
	// DefaultDataDir is the default directory for persisted mock state files.
	DefaultDataDir = ".out/mock/vault"
	stateFileName  = "state.json"
)

// persistence handles loading and saving mock state to JSON files.
type persistence struct {
	dataDir string
}

// newPersistence creates a persistence handler for the given directory.
// If dataDir is empty, persistence is disabled (in-memory only).
func newPersistence(dataDir string) *persistence {
	return &persistence{dataDir: dataDir}
}

// enabled returns true if file persistence is configured.
func (p *persistence) enabled() bool {
	return p.dataDir != ""
}

// load reads the state from the JSON file on disk.
// Returns a fresh empty state if the file does not exist.
func (p *persistence) load() (*envvault.State, error) {
	if !p.enabled() {
		return newState(), nil
	}

	filePath := filepath.Join(p.dataDir, stateFileName)

	data, err := os.ReadFile(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return newState(), nil
		}
		return nil, fmt.Errorf("read mock state file %q: %w", filePath, err)
	}

	var s envvault.State
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse mock state file %q: %w", filePath, err)
	}

	// Ensure all maps are initialized (JSON null → nil map)
	if s.Secrets == nil {
		s.Secrets = make(map[string]map[string]interface{})
	}
	if s.Policies == nil {
		s.Policies = make(map[string]string)
	}
	if s.Auths == nil {
		s.Auths = make(map[string]envvault.AuthMount)
	}
	if s.Engines == nil {
		s.Engines = make(map[string]envvault.EngineMount)
	}
	if s.Logical == nil {
		s.Logical = make(map[string]map[string]interface{})
	}

	return &s, nil
}

// save writes the current state to the JSON file on disk.
func (p *persistence) save(s *envvault.State) error {
	if !p.enabled() {
		return nil
	}

	if err := os.MkdirAll(p.dataDir, 0o755); err != nil {
		return fmt.Errorf("create mock data dir %q: %w", p.dataDir, err)
	}

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal mock state: %w", err)
	}

	filePath := filepath.Join(p.dataDir, stateFileName)
	if err := os.WriteFile(filePath, data, 0o644); err != nil {
		return fmt.Errorf("write mock state file %q: %w", filePath, err)
	}

	return nil
}

// clear removes the persisted state file.
func (p *persistence) clear() error {
	if !p.enabled() {
		return nil
	}

	filePath := filepath.Join(p.dataDir, stateFileName)
	if err := os.Remove(filePath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove mock state file %q: %w", filePath, err)
	}
	return nil
}
