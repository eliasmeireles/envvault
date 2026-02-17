package vault

import (
	"fmt"
	"os"
	"sync"
	"testing"

	"github.com/eliasmeireles/envvault"
)

// TestFullLifecycleAllResources simulates a real Vault admin session:
// mount engines → enable auth → create policies → create roles → write secrets.
// Then verifies everything, then tears down in reverse order.
func TestFullLifecycleAllResources(t *testing.T) {
	m := mustNew(t, envvault.FullPermission())

	// --- Setup phase ---
	requireNoError(t, m.MountEngine("secret", "kv", "KV v2", map[string]string{"version": "2"}))
	requireNoError(t, m.MountEngine("transit", "transit", "Encryption", nil))

	requireNoError(t, m.EnableAuth("kubernetes", "kubernetes", "K8s auth"))
	requireNoError(t, m.EnableAuth("approle", "approle", "CI auth"))

	requireNoError(t, m.PutPolicy("ci-read", `path "secret/*" { capabilities = ["read"] }`))
	requireNoError(t, m.PutPolicy("ci-write", `path "secret/*" { capabilities = ["create","update"] }`))

	requireNoError(t, m.Write("auth/kubernetes/role/ci-runner", map[string]interface{}{
		"bound_service_account_names":      "runner",
		"bound_service_account_namespaces": "ci",
		"policies":                         "ci-read,ci-write",
		"ttl":                              "1h",
	}))

	requireNoError(t, m.WriteSecret("secret/data/myapp/prod", map[string]interface{}{
		"DB_HOST":     "prod-db.internal",
		"DB_PASSWORD": "super-secret",
		"API_KEY":     "ak_prod_12345",
	}))

	// --- Verify phase ---
	engines, _ := m.ListEngines()
	if len(engines) != 2 {
		t.Fatalf("expected 2 engines, got %d", len(engines))
	}

	auths, _ := m.ListAuth()
	if len(auths) != 2 {
		t.Fatalf("expected 2 auth methods, got %d", len(auths))
	}

	policies, _ := m.ListPolicies()
	if len(policies) != 2 {
		t.Fatalf("expected 2 policies, got %d", len(policies))
	}

	roleData, _ := m.Read("auth/kubernetes/role/ci-runner")
	if roleData["policies"] != "ci-read,ci-write" {
		t.Errorf("unexpected role policies: %v", roleData["policies"])
	}

	secrets, _ := m.ReadSecret("secret/data/myapp/prod")
	if secrets["DB_HOST"] != "prod-db.internal" {
		t.Errorf("unexpected DB_HOST: %v", secrets["DB_HOST"])
	}

	// --- Teardown phase (reverse order) ---
	requireNoError(t, m.WriteSecret("secret/data/myapp/prod", map[string]interface{}{}))
	requireNoError(t, m.Delete("auth/kubernetes/role/ci-runner"))
	requireNoError(t, m.DeletePolicy("ci-read"))
	requireNoError(t, m.DeletePolicy("ci-write"))
	requireNoError(t, m.DisableAuth("kubernetes"))
	requireNoError(t, m.DisableAuth("approle"))
	requireNoError(t, m.UnmountEngine("secret"))
	requireNoError(t, m.UnmountEngine("transit"))

	// --- Verify teardown ---
	enginesAfter, _ := m.ListEngines()
	if len(enginesAfter) != 0 {
		t.Errorf("expected 0 engines after teardown, got %d", len(enginesAfter))
	}
	authsAfter, _ := m.ListAuth()
	if len(authsAfter) != 0 {
		t.Errorf("expected 0 auths after teardown, got %d", len(authsAfter))
	}
	policiesAfter, _ := m.ListPolicies()
	if len(policiesAfter) != 0 {
		t.Errorf("expected 0 policies after teardown, got %d", len(policiesAfter))
	}
}

// TestMustNewPanicsOnError verifies MustNew panics when persistence dir is invalid.
func TestMustNewPanicsOnError(t *testing.T) {
	defer func() {
		if r := recover(); r == nil {
			t.Error("expected MustNew to panic on invalid persistence")
		}
	}()

	// Use a file as dataDir (not a directory) to force load error
	tmpFile := t.TempDir() + "/file.txt"
	if err := writeTestFile(tmpFile, "not a dir"); err != nil {
		t.Fatal(err)
	}
	// Try to use the file path as a directory — state.json inside a file path will fail
	MustNew(envvault.FullPermission(), WithDataDir(tmpFile+"/nested"))
}

// TestResetClearsAllResourceTypes verifies Reset clears every resource type.
func TestResetClearsAllResourceTypes(t *testing.T) {
	m := mustNew(t, envvault.FullPermission())

	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"k": "v"}))
	requireNoError(t, m.PutPolicy(testPolicyName, testPolicyRules))
	requireNoError(t, m.EnableAuth(testAuthPath, testAuthType, ""))
	requireNoError(t, m.MountEngine(testEnginePath, testEngineType, "", nil))
	requireNoError(t, m.Write(testRolePath, map[string]interface{}{"p": "1"}))

	requireNoError(t, m.Reset())

	data, _ := m.ReadSecret(testSecretPath)
	if data != nil {
		t.Error("secrets not cleared")
	}
	if len(m.GetPolicies()) != 0 {
		t.Error("policies not cleared")
	}
	if len(m.GetAuths()) != 0 {
		t.Error("auths not cleared")
	}
	if len(m.GetEngines()) != 0 {
		t.Error("engines not cleared")
	}
	if m.GetLogical(testRolePath) != nil {
		t.Error("logical not cleared")
	}
}

// TestConcurrentAccess verifies thread safety under concurrent read/write load.
func TestConcurrentAccess(t *testing.T) {
	m := mustNew(t, envvault.FullPermission())

	const goroutines = 50
	var wg sync.WaitGroup
	wg.Add(goroutines)

	for i := 0; i < goroutines; i++ {
		go func(id int) {
			defer wg.Done()

			path := fmt.Sprintf("secret/data/app-%d", id)
			data := map[string]interface{}{"id": fmt.Sprintf("%d", id)}

			if err := m.WriteSecret(path, data); err != nil {
				t.Errorf("goroutine %d: WriteSecret failed: %v", id, err)
				return
			}

			read, err := m.ReadSecret(path)
			if err != nil {
				t.Errorf("goroutine %d: ReadSecret failed: %v", id, err)
				return
			}
			if read["id"] != fmt.Sprintf("%d", id) {
				t.Errorf("goroutine %d: expected id=%d, got %v", id, id, read["id"])
			}
		}(i)
	}

	wg.Wait()
}

// TestConcurrentMixedOperations tests concurrent operations across different resource types.
func TestConcurrentMixedOperations(t *testing.T) {
	m := mustNew(t, envvault.FullPermission())

	var wg sync.WaitGroup
	wg.Add(4)

	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			name := fmt.Sprintf("policy-%d", i)
			_ = m.PutPolicy(name, fmt.Sprintf("rules-%d", i))
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			path := fmt.Sprintf("secret/data/s-%d", i)
			_ = m.WriteSecret(path, map[string]interface{}{"i": i})
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			path := fmt.Sprintf("auth-%d", i)
			_ = m.EnableAuth(path, "token", "")
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			path := fmt.Sprintf("logical/path-%d", i)
			_ = m.Write(path, map[string]interface{}{"i": i})
		}
	}()

	wg.Wait()

	// Verify counts
	pols := m.GetPolicies()
	if len(pols) != 20 {
		t.Errorf("expected 20 policies, got %d", len(pols))
	}
	auths := m.GetAuths()
	if len(auths) != 20 {
		t.Errorf("expected 20 auths, got %d", len(auths))
	}
}

// TestConcurrentReadsDuringWrites verifies reads don't panic during concurrent writes.
func TestConcurrentReadsDuringWrites(t *testing.T) {
	m := mustNew(t, envvault.FullPermission())

	requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"initial": "value"}))

	var wg sync.WaitGroup
	wg.Add(2)

	// Writer goroutine
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_ = m.WriteSecret(testSecretPath, map[string]interface{}{
				"counter": fmt.Sprintf("%d", i),
			})
		}
	}()

	// Reader goroutine
	go func() {
		defer wg.Done()
		for i := 0; i < 100; i++ {
			_, _ = m.ReadSecret(testSecretPath)
		}
	}()

	wg.Wait()

	// Final read should succeed
	data, err := m.ReadSecret(testSecretPath)
	requireNoError(t, err)
	if data == nil {
		t.Error("expected non-nil data after concurrent operations")
	}
}

// writeTestFile is a helper to create a file with content.
func writeTestFile(path, content string) error {
	return os.WriteFile(path, []byte(content), 0o644)
}
