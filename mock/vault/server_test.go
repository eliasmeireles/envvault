package vault

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

const (
	testSecretPath = "secret/data/app"
	testPolicyName = "ci-read"
	testAuthPath   = "k8s-prod"
	testRolePath   = "auth/k8s/role/ci"
)

// ---------- helpers ----------

func mustNew(t *testing.T, perm Permission, opts ...Option) *MockVault {
	t.Helper()
	m, err := New(perm, opts...)
	if err != nil {
		t.Fatalf("failed to create MockVault: %v", err)
	}
	return m
}

func requireNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

func requirePermissionDenied(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected permission denied error")
	}
	if !errors.Is(err, ErrPermissionDenied) {
		t.Errorf("expected ErrPermissionDenied, got: %v", err)
	}
}

// ---------- In-memory tests (full permission) ----------

func TestSecretsCRUD(t *testing.T) {
	m := mustNew(t, FullPermission())

	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{
		"DB_HOST": "localhost",
		"DB_PORT": "5432",
	}))

	data, err := m.ReadSecret(testSecretPath)
	requireNoError(t, err)
	if data["DB_HOST"] != "localhost" {
		t.Errorf("expected DB_HOST=localhost, got %v", data["DB_HOST"])
	}

	// Overwrite
	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{
		"DB_HOST": "prod-db",
	}))
	data, err = m.ReadSecret(testSecretPath)
	requireNoError(t, err)
	if data["DB_HOST"] != "prod-db" {
		t.Errorf("expected DB_HOST=prod-db, got %v", data["DB_HOST"])
	}
	if _, ok := data["DB_PORT"]; ok {
		t.Error("expected DB_PORT to be gone after overwrite")
	}

	// Read nonexistent
	data, err = m.ReadSecret("secret/data/nonexistent")
	requireNoError(t, err)
	if data != nil {
		t.Errorf("expected nil for nonexistent path, got %v", data)
	}
}

func TestPoliciesCRUD(t *testing.T) {
	m := mustNew(t, FullPermission())

	requireNoError(t, m.PutPolicy(testPolicyName, `path "secret/*" { capabilities = ["read"] }`))

	rules, err := m.GetPolicy(testPolicyName)
	requireNoError(t, err)
	if rules != `path "secret/*" { capabilities = ["read"] }` {
		t.Errorf("unexpected rules: %s", rules)
	}

	names, err := m.ListPolicies()
	requireNoError(t, err)
	if len(names) != 1 || names[0] != testPolicyName {
		t.Errorf("expected [ci-read], got %v", names)
	}

	requireNoError(t, m.DeletePolicy(testPolicyName))

	_, err = m.GetPolicy(testPolicyName)
	if err == nil {
		t.Error("expected error after delete")
	}
}

func TestAuthCRUD(t *testing.T) {
	m := mustNew(t, FullPermission())

	requireNoError(t, m.EnableAuth(testAuthPath, "kubernetes", "K8s prod"))

	auths, err := m.ListAuth()
	requireNoError(t, err)
	if a, ok := auths[testAuthPath]; !ok {
		t.Error("expected k8s-prod auth")
	} else if a.Type != "kubernetes" {
		t.Errorf("expected type kubernetes, got %s", a.Type)
	}

	// Duplicate enable
	err = m.EnableAuth(testAuthPath, "kubernetes", "dup")
	if err == nil {
		t.Error("expected error for duplicate enable")
	}

	requireNoError(t, m.DisableAuth(testAuthPath))

	auths, err = m.ListAuth()
	requireNoError(t, err)
	if _, ok := auths[testAuthPath]; ok {
		t.Error("expected auth to be disabled")
	}
}

func TestEngineCRUD(t *testing.T) {
	m := mustNew(t, FullPermission())

	requireNoError(t, m.MountEngine("secret", "kv", "KV v2", map[string]string{"version": "2"}))

	engines, err := m.ListEngines()
	requireNoError(t, err)
	eng, ok := engines["secret"]
	if !ok {
		t.Fatal("expected engine 'secret'")
	}
	if eng.Type != "kv" {
		t.Errorf("expected type kv, got %s", eng.Type)
	}
	if eng.Options["version"] != "2" {
		t.Errorf("expected version 2, got %s", eng.Options["version"])
	}

	requireNoError(t, m.UnmountEngine("secret"))

	engines, err = m.ListEngines()
	requireNoError(t, err)
	if _, ok := engines["secret"]; ok {
		t.Error("expected engine to be unmounted")
	}
}

func TestLogicalCRUD(t *testing.T) {
	m := mustNew(t, FullPermission())

	requireNoError(t, m.Write(testRolePath, map[string]interface{}{
		"policies": testPolicyName,
		"ttl":      "1h",
	}))

	data, err := m.Read(testRolePath)
	requireNoError(t, err)
	if data["policies"] != testPolicyName {
		t.Errorf("expected policies=ci-read, got %v", data["policies"])
	}

	keys, err := m.List("auth/k8s/role/")
	requireNoError(t, err)
	if len(keys) != 1 {
		t.Errorf("expected 1 key, got %d", len(keys))
	}

	requireNoError(t, m.Delete(testRolePath))

	_, err = m.Read(testRolePath)
	if err == nil {
		t.Error("expected error after delete")
	}
}

func TestReset(t *testing.T) {
	m := mustNew(t, FullPermission())

	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"key": "val"}))
	requireNoError(t, m.PutPolicy("pol", "rules"))
	requireNoError(t, m.EnableAuth("approle", "approle", ""))
	requireNoError(t, m.MountEngine("kv", "kv", "", nil))
	requireNoError(t, m.Write("logical/path", map[string]interface{}{"a": "b"}))

	requireNoError(t, m.Reset())

	data, _ := m.ReadSecret(testSecretPath)
	if data != nil {
		t.Error("expected secrets to be cleared")
	}
	pols := m.GetPolicies()
	if len(pols) != 0 {
		t.Error("expected policies to be cleared")
	}
	auths := m.GetAuths()
	if len(auths) != 0 {
		t.Error("expected auths to be cleared")
	}
	engines := m.GetEngines()
	if len(engines) != 0 {
		t.Error("expected engines to be cleared")
	}
	logical := m.GetLogical("logical/path")
	if logical != nil {
		t.Error("expected logical to be cleared")
	}
}

// ---------- Read-only permission ----------

func TestReadOnlyPermission(t *testing.T) {
	m := mustNew(t, ReadOnlyPermission())

	t.Run("secrets write denied", func(t *testing.T) {
		requirePermissionDenied(t, m.WriteSecret("p", map[string]interface{}{"k": "v"}))
	})
	t.Run("policy write denied", func(t *testing.T) {
		requirePermissionDenied(t, m.PutPolicy("p", "r"))
	})
	t.Run("policy delete denied", func(t *testing.T) {
		requirePermissionDenied(t, m.DeletePolicy("p"))
	})
	t.Run("auth enable denied", func(t *testing.T) {
		requirePermissionDenied(t, m.EnableAuth("p", "t", "d"))
	})
	t.Run("auth disable denied", func(t *testing.T) {
		requirePermissionDenied(t, m.DisableAuth("p"))
	})
	t.Run("engine mount denied", func(t *testing.T) {
		requirePermissionDenied(t, m.MountEngine("p", "t", "d", nil))
	})
	t.Run("engine unmount denied", func(t *testing.T) {
		requirePermissionDenied(t, m.UnmountEngine("p"))
	})
	t.Run("logical write denied", func(t *testing.T) {
		requirePermissionDenied(t, m.Write("p", map[string]interface{}{"k": "v"}))
	})
	t.Run("logical delete denied", func(t *testing.T) {
		requirePermissionDenied(t, m.Delete("p"))
	})
}

// ---------- JSON persistence ----------

func TestPersistence(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), ".out", "mock", "vault")

	t.Run("given write then state is persisted to JSON", func(t *testing.T) {
		m := mustNew(t, FullPermission(), WithDataDir(dataDir))

		requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{
			"DB_HOST": "localhost",
		}))
		requireNoError(t, m.PutPolicy(testPolicyName, "path {}"))
		requireNoError(t, m.EnableAuth("approle", "approle", "CI"))
		requireNoError(t, m.MountEngine("kv", "kv", "KV", map[string]string{"version": "2"}))
		requireNoError(t, m.Write(testRolePath, map[string]interface{}{"policies": testPolicyName}))

		// Verify file exists
		stateFile := filepath.Join(dataDir, stateFileName)
		if _, err := os.Stat(stateFile); os.IsNotExist(err) {
			t.Fatal("expected state.json to exist")
		}
	})

	t.Run("given persisted state then new instance loads it", func(t *testing.T) {
		m := mustNew(t, FullPermission(), WithDataDir(dataDir))

		// Verify secrets survived
		data, err := m.ReadSecret(testSecretPath)
		requireNoError(t, err)
		if data["DB_HOST"] != "localhost" {
			t.Errorf("expected DB_HOST=localhost, got %v", data["DB_HOST"])
		}

		// Verify policies survived
		rules, err := m.GetPolicy(testPolicyName)
		requireNoError(t, err)
		if rules != "path {}" {
			t.Errorf("expected 'path {}', got %q", rules)
		}

		// Verify auths survived
		auths := m.GetAuths()
		if _, ok := auths["approle"]; !ok {
			t.Error("expected approle auth to survive")
		}

		// Verify engines survived
		engines := m.GetEngines()
		if _, ok := engines["kv"]; !ok {
			t.Error("expected kv engine to survive")
		}

		// Verify logical survived
		logical := m.GetLogical(testRolePath)
		if logical == nil || logical["policies"] != testPolicyName {
			t.Error("expected logical role data to survive")
		}
	})

	t.Run("given reset then persisted state is cleared", func(t *testing.T) {
		m := mustNew(t, FullPermission(), WithDataDir(dataDir))

		requireNoError(t, m.Reset())

		stateFile := filepath.Join(dataDir, stateFileName)
		if _, err := os.Stat(stateFile); !os.IsNotExist(err) {
			t.Error("expected state.json to be removed after reset")
		}

		// New instance should start fresh
		m2 := mustNew(t, FullPermission(), WithDataDir(dataDir))
		data, _ := m2.ReadSecret(testSecretPath)
		if data != nil {
			t.Error("expected empty state after reset")
		}
	})
}

func TestPersistenceDisabledByDefault(t *testing.T) {
	m := mustNew(t, FullPermission())

	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"k": "v"}))

	// No file should be created
	if _, err := os.Stat(filepath.Join(DefaultDataDir, stateFileName)); !os.IsNotExist(err) {
		t.Error("expected no state file when persistence is disabled")
	}
}
