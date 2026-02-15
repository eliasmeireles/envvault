# Mock Vault Server

An in-memory HashiCorp Vault mock for Go tests. Implements all Vault resource interfaces with configurable permissions and optional JSON file persistence — no Docker, no network, no external dependencies.

## Features

- **In-memory Vault simulation** — secrets (KV v2), policies, auth methods, secrets engines, and logical paths (roles)
- **Configurable permissions** — simulate admin, read-only, or custom permission levels
- **JSON file persistence** — optionally persist state to `.out/mock/vault/state.json` across test runs
- **Thread-safe** — `sync.RWMutex` protected, passes Go race detector
- **Copy-on-read/write** — prevents accidental mutation between test steps
- **State inspection helpers** — `GetSecrets`, `GetPolicies`, `GetAuths`, `GetEngines`, `GetLogical` for assertions

## Installation

```bash
go get github.com/eliasmeireles/envvault/mock/vault
```

## Quick Start

### In-memory only (default)

```go
package myapp_test

import (
    "testing"

    mockvault "github.com/eliasmeireles/envvault/mock/vault"
)

func TestMyVaultIntegration(t *testing.T) {
    // Create mock with full permissions (read + write + delete)
    mock := mockvault.MustNew(mockvault.FullPermission())

    // Write a secret (simulates Vault KV v2)
    err := mock.WriteSecret("secret/data/myapp", map[string]interface{}{
        "DB_HOST":     "localhost",
        "DB_PASSWORD": "s3cret",
    })
    if err != nil {
        t.Fatal(err)
    }

    // Read it back
    data, err := mock.ReadSecret("secret/data/myapp")
    if err != nil {
        t.Fatal(err)
    }

    if data["DB_HOST"] != "localhost" {
        t.Errorf("expected localhost, got %v", data["DB_HOST"])
    }
}
```

### With JSON persistence

State is saved to disk after every write and loaded on creation:

```go
mock, err := mockvault.New(
    mockvault.FullPermission(),
    mockvault.WithDataDir(mockvault.DefaultDataDir), // .out/mock/vault/
)
if err != nil {
    t.Fatal(err)
}

// Data persists across test runs in .out/mock/vault/state.json
mock.WriteSecret("secret/data/app", map[string]interface{}{"KEY": "VALUE"})

// Later, in another test or run:
mock2, _ := mockvault.New(mockvault.FullPermission(), mockvault.WithDataDir(mockvault.DefaultDataDir))
data, _ := mock2.ReadSecret("secret/data/app") // KEY=VALUE still there
```

> **Note:** Add `.out/` to your `.gitignore` to avoid committing persisted state.

## Interfaces

`MockVault` implements all five interfaces in a single struct:

| Interface | Methods | Simulates |
|---|---|---|
| `SecretReadWriter` | `ReadSecret`, `WriteSecret` | Vault KV v2 secrets |
| `PolicyManager` | `ListPolicies`, `GetPolicy`, `PutPolicy`, `DeletePolicy` | `sys/policy/*` |
| `AuthManager` | `EnableAuth`, `DisableAuth`, `ListAuth` | `sys/auth/*` |
| `EngineManager` | `MountEngine`, `UnmountEngine`, `ListEngines` | `sys/mounts/*` |
| `LogicalWriter` | `Write`, `Read`, `Delete`, `List` | Roles, generic paths |

This means you can pass a single `MockVault` instance to any component that depends on these interfaces:

```go
mock := mockvault.MustNew(mockvault.FullPermission())

applier := vault.NewApplierFromInterfaces(
    mock, // SecretReadWriter
    mock, // PolicyManager
    mock, // AuthManager
    mock, // EngineManager
    mock, // LogicalWriter
)
```

## Permission Model

Control which operations are allowed via the `Permission` struct:

```go
type Permission struct {
    Read   bool // ReadSecret, ListPolicies, GetPolicy, ListAuth, ListEngines, Read, List
    Write  bool // WriteSecret, PutPolicy, EnableAuth, MountEngine, Write
    Delete bool // DeletePolicy, DisableAuth, UnmountEngine, Delete
}
```

### Built-in presets

| Preset | Read | Write | Delete | Use case |
|---|---|---|---|---|
| `FullPermission()` | ✅ | ✅ | ✅ | Admin user |
| `ReadOnlyPermission()` | ✅ | ❌ | ❌ | Limited user |

### Custom permissions

```go
// Can create but not delete
writeOnly := mockvault.Permission{Read: true, Write: true, Delete: false}
mock := mockvault.MustNew(writeOnly)

mock.PutPolicy("ci-read", "rules")   // OK
mock.DeletePolicy("ci-read")          // returns ErrPermissionDenied
```

When a permission is denied, `ErrPermissionDenied` is returned and can be checked with `errors.Is()`:

```go
err := mock.WriteSecret("path", data)
if errors.Is(err, mockvault.ErrPermissionDenied) {
    // handle denied
}
```

## API Reference

### Constructor

```go
// New creates a MockVault. Returns error if persistence load fails.
func New(perm Permission, opts ...Option) (*MockVault, error)

// MustNew is like New but panics on error. Ideal for test setup.
func MustNew(perm Permission, opts ...Option) *MockVault
```

### Options

```go
// WithDataDir enables JSON persistence at the given directory.
func WithDataDir(dir string) Option

// DefaultDataDir is ".out/mock/vault"
const DefaultDataDir = ".out/mock/vault"
```

### Operations

```go
// Secrets (KV v2)
mock.WriteSecret(path string, data map[string]interface{}) error
mock.ReadSecret(path string) (map[string]interface{}, error)

// Policies
mock.PutPolicy(name, rules string) error
mock.GetPolicy(name string) (string, error)
mock.ListPolicies() ([]string, error)
mock.DeletePolicy(name string) error

// Auth methods
mock.EnableAuth(path, authType, description string) error
mock.DisableAuth(path string) error
mock.ListAuth() (map[string]AuthMount, error)

// Secrets engines
mock.MountEngine(path, engineType, description string, options map[string]string) error
mock.UnmountEngine(path string) error
mock.ListEngines() (map[string]EngineMount, error)

// Logical (roles, generic paths)
mock.Write(path string, data map[string]interface{}) error
mock.Read(path string) (map[string]interface{}, error)
mock.Delete(path string) error
mock.List(path string) ([]interface{}, error)

// State management
mock.Reset() error  // Clears all in-memory state and persisted files
```

### State Inspection (for test assertions)

```go
mock.GetSecrets(path string) map[string]interface{}
mock.GetPolicies() map[string]string
mock.GetAuths() map[string]AuthMount
mock.GetEngines() map[string]EngineMount
mock.GetLogical(path string) map[string]interface{}
```

## Examples

### Simulate a full Vault admin session

```go
func TestFullVaultSetup(t *testing.T) {
    mock := mockvault.MustNew(mockvault.FullPermission())

    // 1. Mount secrets engine
    mock.MountEngine("secret", "kv", "KV v2", map[string]string{"version": "2"})

    // 2. Enable auth method
    mock.EnableAuth("kubernetes", "kubernetes", "K8s production")

    // 3. Create policies
    mock.PutPolicy("ci-read", `path "secret/*" { capabilities = ["read"] }`)

    // 4. Create role
    mock.Write("auth/kubernetes/role/ci-runner", map[string]interface{}{
        "bound_service_account_names":      "runner",
        "bound_service_account_namespaces": "ci",
        "policies":                         "ci-read",
        "ttl":                              "1h",
    })

    // 5. Write secrets
    mock.WriteSecret("secret/data/myapp/prod", map[string]interface{}{
        "DB_HOST":     "prod-db.internal",
        "DB_PASSWORD": "super-secret",
    })

    // Assert
    secrets := mock.GetSecrets("secret/data/myapp/prod")
    if secrets["DB_HOST"] != "prod-db.internal" {
        t.Error("unexpected DB_HOST")
    }
}
```

### Test permission denied scenarios

```go
func TestReadOnlyUser(t *testing.T) {
    mock := mockvault.MustNew(mockvault.ReadOnlyPermission())

    err := mock.WriteSecret("secret/data/app", map[string]interface{}{"k": "v"})
    if !errors.Is(err, mockvault.ErrPermissionDenied) {
        t.Error("expected write to be denied")
    }

    err = mock.PutPolicy("pol", "rules")
    if !errors.Is(err, mockvault.ErrPermissionDenied) {
        t.Error("expected policy write to be denied")
    }

    // Reads should still work
    _, err = mock.ReadSecret("any/path")
    if err != nil {
        t.Error("reads should be allowed")
    }
}
```

### Persistent mock across test runs

```go
func TestWithPersistence(t *testing.T) {
    dataDir := filepath.Join(t.TempDir(), ".out", "mock", "vault")
    mock := mockvault.MustNew(mockvault.FullPermission(), mockvault.WithDataDir(dataDir))

    mock.WriteSecret("secret/data/app", map[string]interface{}{"KEY": "VALUE"})

    // Simulate a new test run loading the same state
    mock2 := mockvault.MustNew(mockvault.FullPermission(), mockvault.WithDataDir(dataDir))
    data, _ := mock2.ReadSecret("secret/data/app")
    if data["KEY"] != "VALUE" {
        t.Error("expected persisted state to survive")
    }

    // Clean up
    mock2.Reset()
}
```

## Running Tests

```bash
# All mock tests
go test ./mock/vault/ -v

# With race detector
go test ./mock/vault/ -race

# With coverage
go test ./mock/vault/ -coverprofile=coverage.out
go tool cover -html=coverage.out -o coverage.html

# Specific test suite
go test ./mock/vault/ -v -run TestSecretReadWriter
go test ./mock/vault/ -v -run TestPolicyManager
go test ./mock/vault/ -v -run TestAuthManager
go test ./mock/vault/ -v -run TestEngineManager
go test ./mock/vault/ -v -run TestLogicalWriter
go test ./mock/vault/ -v -run TestPermission
go test ./mock/vault/ -v -run TestPersistence
go test ./mock/vault/ -v -run TestFullLifecycle
go test ./mock/vault/ -v -run TestConcurrent
```

## In-Memory Storage Model

| Store | Key | Value | Vault equivalent |
|---|---|---|---|
| `secrets` | path (e.g. `secret/data/app`) | `map[string]interface{}` | KV v2 secret data |
| `policies` | policy name | HCL rules string | `sys/policy/<name>` |
| `auths` | mount path | `AuthMount{Type, Description}` | `sys/auth/<path>` |
| `engines` | mount path | `EngineMount{Type, Description, Options}` | `sys/mounts/<path>` |
| `logical` | full path | `map[string]interface{}` | Generic paths (roles, etc.) |

## File Structure

```
mock/vault/
├── README.md           # This file
├── interfaces.go       # Interface definitions (SecretReadWriter, PolicyManager, etc.)
├── types.go            # Permission, AuthMount, EngineMount, State structs
├── server.go           # MockVault implementation
├── persistence.go      # JSON file persistence (load/save/clear)
├── helpers_test.go     # Shared test constants and helpers
├── secret_test.go      # SecretReadWriter unit tests
├── policy_test.go      # PolicyManager unit tests
├── auth_test.go        # AuthManager unit tests
├── engine_test.go      # EngineManager unit tests
├── logical_test.go     # LogicalWriter unit tests
├── permission_test.go  # Permission model tests (presets + custom)
├── persistence_test.go # JSON persistence tests (save, load, corrupted, null fields)
└── integration_test.go # Full lifecycle, concurrency, and reset tests
```
