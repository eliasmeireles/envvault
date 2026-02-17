package envvault

import (
	"fmt"
)

// ErrPermissionDenied is returned when a mock operation is not allowed
// by the configured Permission level.
var ErrPermissionDenied = fmt.Errorf("permission denied")

// Permission defines which operations a mock user can perform.
type Permission struct {
	Read   bool `json:"read"`
	Write  bool `json:"write"`
	Delete bool `json:"delete"`
}

// FullPermission grants all operations (read, write, delete).
func FullPermission() Permission {
	return Permission{Read: true, Write: true, Delete: true}
}

// ReadOnlyPermission grants only read/list operations.
func ReadOnlyPermission() Permission {
	return Permission{Read: true, Write: false, Delete: false}
}

// AuthMount represents an enabled auth method.
type AuthMount struct {
	Type        string `json:"type"`
	Description string `json:"description"`
}

// EngineMount represents an enabled secrets engine.
type EngineMount struct {
	Type        string            `json:"type"`
	Description string            `json:"description"`
	Options     map[string]string `json:"options,omitempty"`
}

// State holds the complete in-memory state of the mock Vault server.
// It is serialized to/from JSON for persistence.
type State struct {
	Secrets  map[string]map[string]interface{} `json:"secrets"`
	Policies map[string]string                 `json:"policies"`
	Auths    map[string]AuthMount              `json:"auths"`
	Engines  map[string]EngineMount            `json:"engines"`
	Logical  map[string]map[string]interface{} `json:"logical"`
}

// SecretReadWriter abstracts Vault KV v2 secret read/write operations.
type SecretReadWriter interface {
	ReadSecret(path string) (map[string]interface{}, error)
	WriteSecret(path string, data map[string]interface{}) error
}

// PolicyManager abstracts Vault policy CRUD operations.
type PolicyManager interface {
	ListPolicies() ([]string, error)
	GetPolicy(name string) (string, error)
	PutPolicy(name, rules string) error
	DeletePolicy(name string) error
}

// AuthManager abstracts Vault auth method operations.
type AuthManager interface {
	EnableAuth(path, authType, description string) error
	DisableAuth(path string) error
	ListAuth() (map[string]AuthMount, error)
}

// EngineManager abstracts Vault secrets engine operations.
type EngineManager interface {
	MountEngine(path, engineType, description string, options map[string]string) error
	UnmountEngine(path string) error
	ListEngines() (map[string]EngineMount, error)
}

// LogicalWriter abstracts Vault logical read/write/delete operations (for roles, etc.).
type LogicalWriter interface {
	Write(path string, data map[string]interface{}) error
	Read(path string) (map[string]interface{}, error)
	Delete(path string) error
	List(path string) ([]interface{}, error)
}
