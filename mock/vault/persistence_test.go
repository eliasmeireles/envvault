package vault

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/eliasmeireles/envvault"
)

func TestPersistenceSaveAndLoad(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".out", "mock", "vault")

	t.Run("write operations persist to JSON file", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission(), WithDataDir(dataDir))

		requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"DB_HOST": "localhost"}))
		requireNoError(t, m.PutPolicy(testPolicyName, testPolicyRules))
		requireNoError(t, m.EnableAuth(testAuthPath, testAuthType, "K8s"))
		requireNoError(t, m.MountEngine(testEnginePath, testEngineType, "KV", map[string]string{"version": "2"}))
		requireNoError(t, m.Write(testRolePath, map[string]interface{}{"policies": testPolicyName}))

		stateFile := filepath.Join(dataDir, stateFileName)
		if _, err := os.Stat(stateFile); os.IsNotExist(err) {
			t.Fatal("expected state.json to be created")
		}
	})

	t.Run("new instance loads persisted state", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission(), WithDataDir(dataDir))

		data, err := m.ReadSecret(testSecretPath)
		requireNoError(t, err)
		assertMapValue(t, data, "DB_HOST", "localhost")

		rules, err := m.GetPolicy(testPolicyName)
		requireNoError(t, err)
		if rules != testPolicyRules {
			t.Errorf("expected policy rules to survive, got %q", rules)
		}

		auths := m.GetAuths()
		if _, ok := auths[testAuthPath]; !ok {
			t.Error("expected auth to survive")
		}

		engines := m.GetEngines()
		if _, ok := engines[testEnginePath]; !ok {
			t.Error("expected engine to survive")
		}

		logical := m.GetLogical(testRolePath)
		if logical == nil || logical["policies"] != testPolicyName {
			t.Error("expected logical data to survive")
		}
	})

	t.Run("delete operations persist correctly", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission(), WithDataDir(dataDir))

		requireNoError(t, m.DeletePolicy(testPolicyName))
		requireNoError(t, m.DisableAuth(testAuthPath))
		requireNoError(t, m.UnmountEngine(testEnginePath))
		requireNoError(t, m.Delete(testRolePath))

		// Reload and verify deletions persisted
		m2 := mustNew(t, envvault.FullPermission(), WithDataDir(dataDir))

		_, err := m2.GetPolicy(testPolicyName)
		requireError(t, err)

		auths := m2.GetAuths()
		if _, ok := auths[testAuthPath]; ok {
			t.Error("expected auth deletion to persist")
		}

		engines := m2.GetEngines()
		if _, ok := engines[testEnginePath]; ok {
			t.Error("expected engine deletion to persist")
		}

		_, err = m2.Read(testRolePath)
		requireError(t, err)
	})
}

func TestPersistenceReset(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".out", "mock", "vault")
	m := mustNew(t, envvault.FullPermission(), WithDataDir(dataDir))

	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"k": "v"}))
	requireNoError(t, m.PutPolicy("pol", "rules"))

	requireNoError(t, m.Reset())

	stateFile := filepath.Join(dataDir, stateFileName)
	if _, err := os.Stat(stateFile); !os.IsNotExist(err) {
		t.Error("expected state.json to be removed after reset")
	}

	// New instance should start fresh
	m2 := mustNew(t, envvault.FullPermission(), WithDataDir(dataDir))
	data, _ := m2.ReadSecret(testSecretPath)
	if data != nil {
		t.Error("expected empty state after reset")
	}
	pols := m2.GetPolicies()
	if len(pols) != 0 {
		t.Error("expected no policies after reset")
	}
}

func TestPersistenceDisabledByDefault(t *testing.T) {
	m := mustNew(t, envvault.FullPermission())

	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"k": "v"}))

	if _, err := os.Stat(filepath.Join(DefaultDataDir, stateFileName)); !os.IsNotExist(err) {
		t.Error("expected no state file when persistence is disabled")
	}
}

func TestPersistenceCorruptedFile(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".out", "mock", "vault")
	requireNoError(t, os.MkdirAll(dataDir, 0o755))

	stateFile := filepath.Join(dataDir, stateFileName)
	requireNoError(t, os.WriteFile(stateFile, []byte("not valid json{{{"), 0o644))

	_, err := New(envvault.FullPermission(), WithDataDir(dataDir))
	if err == nil {
		t.Fatal("expected error when loading corrupted state file")
	}
}

func TestPersistenceEmptyJSONFile(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".out", "mock", "vault")
	requireNoError(t, os.MkdirAll(dataDir, 0o755))

	// Write valid JSON with empty/null fields
	stateFile := filepath.Join(dataDir, stateFileName)
	requireNoError(t, os.WriteFile(stateFile, []byte(`{}`), 0o644))

	m := mustNew(t, envvault.FullPermission(), WithDataDir(dataDir))

	// All maps should be initialized, not nil
	data, err := m.ReadSecret("any")
	requireNoError(t, err)
	if data != nil {
		t.Error("expected nil for nonexistent secret")
	}

	names, err := m.ListPolicies()
	requireNoError(t, err)
	if len(names) != 0 {
		t.Error("expected empty policies")
	}

	// Should be able to write without panic
	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"k": "v"}))
	requireNoError(t, m.PutPolicy("p", "r"))
	requireNoError(t, m.EnableAuth("a", "t", "d"))
	requireNoError(t, m.MountEngine("e", "t", "d", nil))
	requireNoError(t, m.Write("l", map[string]interface{}{"k": "v"}))
}

func TestPersistenceNullFieldsInJSON(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".out", "mock", "vault")
	requireNoError(t, os.MkdirAll(dataDir, 0o755))

	// Write JSON with explicit null fields
	state := `{"secrets":null,"policies":null,"auths":null,"engines":null,"logical":null}`
	stateFile := filepath.Join(dataDir, stateFileName)
	requireNoError(t, os.WriteFile(stateFile, []byte(state), 0o644))

	m := mustNew(t, envvault.FullPermission(), WithDataDir(dataDir))

	// All operations should work without nil map panics
	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"k": "v"}))
	requireNoError(t, m.PutPolicy("p", "r"))
	requireNoError(t, m.EnableAuth("a", "t", "d"))
	requireNoError(t, m.MountEngine("e", "t", "d", nil))
	requireNoError(t, m.Write("l", map[string]interface{}{"k": "v"}))
}

func TestPersistenceFileFormat(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".out", "mock", "vault")
	m := mustNew(t, envvault.FullPermission(), WithDataDir(dataDir))

	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"KEY": "VALUE"}))

	stateFile := filepath.Join(dataDir, stateFileName)
	raw, err := os.ReadFile(stateFile)
	requireNoError(t, err)

	// Should be valid JSON
	var parsed envvault.State
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("state.json is not valid JSON: %v", err)
	}

	// Should contain the secret we wrote
	secretData, ok := parsed.Secrets[testSecretPath]
	if !ok {
		t.Fatal("expected secret path in JSON")
	}
	if secretData["KEY"] != "VALUE" {
		t.Errorf("expected KEY=VALUE in JSON, got %v", secretData["KEY"])
	}

	// Should be indented (human-readable)
	if len(raw) < 10 || raw[0] != '{' {
		t.Error("expected indented JSON output")
	}
}

func TestPersistenceResetOnEmptyDir(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".out", "mock", "vault")
	m := mustNew(t, envvault.FullPermission(), WithDataDir(dataDir))

	// Reset without any prior writes should not error
	requireNoError(t, m.Reset())
}

func TestPersistenceMultipleWritesPersistLatest(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".out", "mock", "vault")
	m := mustNew(t, envvault.FullPermission(), WithDataDir(dataDir))

	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"v": "1"}))
	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"v": "2"}))
	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"v": "3"}))

	// Reload and verify only latest value
	m2 := mustNew(t, envvault.FullPermission(), WithDataDir(dataDir))
	data, _ := m2.ReadSecret(testSecretPath)
	assertMapValue(t, data, "v", "3")
}
