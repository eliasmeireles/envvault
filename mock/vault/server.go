package vault

import (
	"fmt"
	"sync"

	"github.com/eliasmeireles/envvault"
)

// Option configures a MockVault instance.
type Option func(*MockVault)

// WithDataDir enables JSON file persistence at the given directory.
// State is loaded on creation and saved after every write operation.
// Use DefaultDataDir (".out/mock/vault") for the standard location.
func WithDataDir(dir string) Option {
	return func(m *MockVault) {
		m.persist = newPersistence(dir)
	}
}

// MockVault is an in-memory Vault mock that implements all vault interfaces.
// It supports configurable permissions and optional JSON file persistence.
type MockVault struct {
	mu      sync.RWMutex
	perm    envvault.Permission
	state   *envvault.State
	persist *persistence
}

// New creates a MockVault with the given permission level and options.
//
// Without options, state is purely in-memory.
// Use WithDataDir to enable JSON persistence:
//
//	mock := vault.New(vault.FullPermission(), vault.WithDataDir(vault.DefaultDataDir))
func New(perm envvault.Permission, opts ...Option) (*MockVault, error) {
	m := &MockVault{
		perm:    perm,
		persist: newPersistence(""),
	}

	for _, opt := range opts {
		opt(m)
	}

	state, err := m.persist.load()
	if err != nil {
		return nil, fmt.Errorf("load mock state: %w", err)
	}
	m.state = state

	return m, nil
}

// MustNew is like New but panics on error. Useful in test setup.
func MustNew(perm envvault.Permission, opts ...Option) *MockVault {
	m, err := New(perm, opts...)
	if err != nil {
		panic(fmt.Sprintf("mock vault: %v", err))
	}
	return m
}

// Reset clears all in-memory state and removes persisted files.
func (m *MockVault) Reset() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.state = newState()
	return m.persist.clear()
}

// save persists the current state to disk (if persistence is enabled).
// Must be called with m.mu held (write lock).
func (m *MockVault) save() error {
	return m.persist.save(m.state)
}

// ---------- SecretReadWriter ----------

// ReadSecret reads a secret from the in-memory store.
func (m *MockVault) ReadSecret(path string) (map[string]interface{}, error) {
	if !m.perm.Read {
		return nil, envvault.ErrPermissionDenied
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	data, ok := m.state.Secrets[path]
	if !ok {
		return nil, nil
	}
	return copyMap(data), nil
}

// WriteSecret writes a secret to the in-memory store and persists state.
func (m *MockVault) WriteSecret(path string, data map[string]interface{}) error {
	if !m.perm.Write {
		return envvault.ErrPermissionDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	m.state.Secrets[path] = copyMap(data)
	return m.save()
}

// ---------- PolicyManager ----------

// ListPolicies returns all policy names.
func (m *MockVault) ListPolicies() ([]string, error) {
	if !m.perm.Read {
		return nil, envvault.ErrPermissionDenied
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	names := make([]string, 0, len(m.state.Policies))
	for name := range m.state.Policies {
		names = append(names, name)
	}
	return names, nil
}

// GetPolicy returns the rules for a policy.
func (m *MockVault) GetPolicy(name string) (string, error) {
	if !m.perm.Read {
		return "", envvault.ErrPermissionDenied
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	rules, ok := m.state.Policies[name]
	if !ok {
		return "", fmt.Errorf("policy %q not found", name)
	}
	return rules, nil
}

// PutPolicy creates or updates a policy and persists state.
func (m *MockVault) PutPolicy(name, rules string) error {
	if !m.perm.Write {
		return envvault.ErrPermissionDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	m.state.Policies[name] = rules
	return m.save()
}

// DeletePolicy removes a policy and persists state.
func (m *MockVault) DeletePolicy(name string) error {
	if !m.perm.Delete {
		return envvault.ErrPermissionDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.state.Policies[name]; !ok {
		return fmt.Errorf("policy %q not found", name)
	}
	delete(m.state.Policies, name)
	return m.save()
}

// ---------- AuthManager ----------

// EnableAuth enables an auth method at the given path and persists state.
func (m *MockVault) EnableAuth(path, authType, description string) error {
	if !m.perm.Write {
		return envvault.ErrPermissionDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.state.Auths[path]; ok {
		return fmt.Errorf("auth already enabled at %q", path)
	}
	m.state.Auths[path] = envvault.AuthMount{Type: authType, Description: description}
	return m.save()
}

// DisableAuth disables an auth method at the given path and persists state.
func (m *MockVault) DisableAuth(path string) error {
	if !m.perm.Delete {
		return envvault.ErrPermissionDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.state.Auths[path]; !ok {
		return fmt.Errorf("no auth at %q", path)
	}
	delete(m.state.Auths, path)
	return m.save()
}

// ListAuth returns all enabled auth methods.
func (m *MockVault) ListAuth() (map[string]envvault.AuthMount, error) {
	if !m.perm.Read {
		return nil, envvault.ErrPermissionDenied
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	cp := make(map[string]envvault.AuthMount, len(m.state.Auths))
	for k, v := range m.state.Auths {
		cp[k] = v
	}
	return cp, nil
}

// ---------- EngineManager ----------

// MountEngine enables a secrets engine at the given path and persists state.
func (m *MockVault) MountEngine(
	path, engineType, description string,
	options map[string]string,
) error {
	if !m.perm.Write {
		return envvault.ErrPermissionDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.state.Engines[path]; ok {
		return fmt.Errorf("engine already mounted at %q", path)
	}
	m.state.Engines[path] = envvault.EngineMount{
		Type:        engineType,
		Description: description,
		Options:     options,
	}
	return m.save()
}

// UnmountEngine disables a secrets engine at the given path and persists state.
func (m *MockVault) UnmountEngine(path string) error {
	if !m.perm.Delete {
		return envvault.ErrPermissionDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.state.Engines[path]; !ok {
		return fmt.Errorf("no engine at %q", path)
	}
	delete(m.state.Engines, path)
	return m.save()
}

// ListEngines returns all enabled secrets engines.
func (m *MockVault) ListEngines() (map[string]envvault.EngineMount, error) {
	if !m.perm.Read {
		return nil, envvault.ErrPermissionDenied
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	cp := make(map[string]envvault.EngineMount, len(m.state.Engines))
	for k, v := range m.state.Engines {
		cp[k] = v
	}
	return cp, nil
}

// ---------- LogicalWriter ----------

// Write stores data at the given logical path and persists state.
func (m *MockVault) Write(path string, data map[string]interface{}) error {
	if !m.perm.Write {
		return envvault.ErrPermissionDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	m.state.Logical[path] = copyMap(data)
	return m.save()
}

// Read returns data at the given logical path.
func (m *MockVault) Read(path string) (map[string]interface{}, error) {
	if !m.perm.Read {
		return nil, envvault.ErrPermissionDenied
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	data, ok := m.state.Logical[path]
	if !ok {
		return nil, fmt.Errorf("not found: %s", path)
	}
	return copyMap(data), nil
}

// Delete removes data at the given logical path and persists state.
func (m *MockVault) Delete(path string) error {
	if !m.perm.Delete {
		return envvault.ErrPermissionDenied
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.state.Logical[path]; !ok {
		return fmt.Errorf("not found: %s", path)
	}
	delete(m.state.Logical, path)
	return m.save()
}

// List returns keys under the given logical path prefix.
func (m *MockVault) List(path string) ([]interface{}, error) {
	if !m.perm.Read {
		return nil, envvault.ErrPermissionDenied
	}
	m.mu.RLock()
	defer m.mu.RUnlock()

	var keys []interface{}
	for k := range m.state.Logical {
		if len(k) > len(path) && k[:len(path)] == path {
			keys = append(keys, k[len(path):])
		}
	}
	return keys, nil
}

// ---------- State inspection helpers (for test assertions) ----------

// GetSecrets returns the raw secrets map for a path. For test assertions only.
func (m *MockVault) GetSecrets(path string) map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state.Secrets[path]
}

// GetPolicies returns all stored policies. For test assertions only.
func (m *MockVault) GetPolicies() map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cp := make(map[string]string, len(m.state.Policies))
	for k, v := range m.state.Policies {
		cp[k] = v
	}
	return cp
}

// GetAuths returns all enabled auth methods. For test assertions only.
func (m *MockVault) GetAuths() map[string]envvault.AuthMount {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cp := make(map[string]envvault.AuthMount, len(m.state.Auths))
	for k, v := range m.state.Auths {
		cp[k] = v
	}
	return cp
}

// GetEngines returns all enabled engines. For test assertions only.
func (m *MockVault) GetEngines() map[string]envvault.EngineMount {
	m.mu.RLock()
	defer m.mu.RUnlock()

	cp := make(map[string]envvault.EngineMount, len(m.state.Engines))
	for k, v := range m.state.Engines {
		cp[k] = v
	}
	return cp
}

// GetLogical returns the raw logical data for a path. For test assertions only.
func (m *MockVault) GetLogical(path string) map[string]interface{} {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.state.Logical[path]
}

// ---------- internal helpers ----------

// copyMap returns a shallow copy of a map[string]interface{}.
func copyMap(src map[string]interface{}) map[string]interface{} {
	cp := make(map[string]interface{}, len(src))
	for k, v := range src {
		cp[k] = v
	}
	return cp
}
