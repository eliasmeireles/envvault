// Package vault provides an in-memory mock Vault server with configurable
// permissions and optional JSON file persistence. It implements interfaces
// for secrets, policies, auth methods, secrets engines, and logical operations,
// enabling integration testing without a real Vault instance.
package vault

import (
	"github.com/eliasmeireles/envvault"
)

// newState creates an empty State with initialized maps.
func newState() *envvault.State {
	return &envvault.State{
		Secrets:  make(map[string]map[string]interface{}),
		Policies: make(map[string]string),
		Auths:    make(map[string]envvault.AuthMount),
		Engines:  make(map[string]envvault.EngineMount),
		Logical:  make(map[string]map[string]interface{}),
	}
}
