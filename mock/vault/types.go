// Package vault provides an in-memory mock Vault server with configurable
// permissions and optional JSON file persistence. It implements interfaces
// for secrets, policies, auth methods, secrets engines, and logical operations,
// enabling integration testing without a real Vault instance.
package vault

import "fmt"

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

// newState creates an empty State with initialized maps.
func newState() *State {
	return &State{
		Secrets:  make(map[string]map[string]interface{}),
		Policies: make(map[string]string),
		Auths:    make(map[string]AuthMount),
		Engines:  make(map[string]EngineMount),
		Logical:  make(map[string]map[string]interface{}),
	}
}
