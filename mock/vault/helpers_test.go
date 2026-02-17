package vault

import (
	"errors"
	"testing"

	"github.com/eliasmeireles/envvault"
)

// ---------- Shared test constants ----------

const (
	testSecretPath  = "secret/data/app"
	testPolicyName  = "ci-read"
	testPolicyRules = `path "secret/*" { capabilities = ["read"] }`
	testAuthPath    = "k8s-prod"
	testAuthType    = "kubernetes"
	testEnginePath  = "secret"
	testEngineType  = "kv"
	testRolePath    = "auth/k8s/role/ci"
)

// ---------- Test helpers ----------

// mustNew creates a MockVault or fails the test.
func mustNew(t *testing.T, perm envvault.Permission, opts ...Option) *MockVault {
	t.Helper()
	m, err := New(perm, opts...)
	if err != nil {
		t.Fatalf("failed to create MockVault: %v", err)
	}
	return m
}

// requireNoError fails the test immediately if err is not nil.
func requireNoError(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}

// requireError fails the test if err is nil.
func requireError(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected an error, got nil")
	}
}

// requirePermissionDenied fails the test if err is nil or is not ErrPermissionDenied.
func requirePermissionDenied(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected permission denied error, got nil")
	}
	if !errors.Is(err, envvault.ErrPermissionDenied) {
		t.Errorf("expected ErrPermissionDenied, got: %v", err)
	}
}

// assertMapValue checks that data[key] == expected.
func assertMapValue(t *testing.T, data map[string]interface{}, key string, expected interface{}) {
	t.Helper()
	got, ok := data[key]
	if !ok {
		t.Errorf("expected key %q to be present in map", key)
		return
	}
	if got != expected {
		t.Errorf("key %q: expected %v, got %v", key, expected, got)
	}
}
