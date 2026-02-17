package vault

import (
	"testing"

	"github.com/eliasmeireles/envvault"
)

func TestSecretReadWriter(t *testing.T) {
	t.Run("write and read secret", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{
			"DB_HOST": "localhost",
			"DB_PORT": "5432",
		}))

		data, err := m.ReadSecret(testSecretPath)
		requireNoError(t, err)
		assertMapValue(t, data, "DB_HOST", "localhost")
		assertMapValue(t, data, "DB_PORT", "5432")
	})

	t.Run("overwrite replaces entire secret", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{
			"KEY_A": "val-a",
			"KEY_B": "val-b",
		}))
		requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{
			"KEY_A": "updated",
		}))

		data, err := m.ReadSecret(testSecretPath)
		requireNoError(t, err)
		assertMapValue(t, data, "KEY_A", "updated")
		if _, ok := data["KEY_B"]; ok {
			t.Error("expected KEY_B to be gone after full overwrite")
		}
	})

	t.Run("read nonexistent path returns nil without error", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		data, err := m.ReadSecret("secret/data/nonexistent")
		requireNoError(t, err)
		if data != nil {
			t.Errorf("expected nil for nonexistent path, got %v", data)
		}
	})

	t.Run("write returns copy isolation", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		original := map[string]interface{}{"KEY": "original"}
		requireNoError(t, m.WriteSecret(testSecretPath, original))

		// Mutate the original map after writing
		original["KEY"] = "mutated"

		data, err := m.ReadSecret(testSecretPath)
		requireNoError(t, err)
		assertMapValue(t, data, "KEY", "original")
	})

	t.Run("read returns copy isolation", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"KEY": "original"}))

		data1, _ := m.ReadSecret(testSecretPath)
		data1["KEY"] = "mutated-by-reader"

		data2, _ := m.ReadSecret(testSecretPath)
		assertMapValue(t, data2, "KEY", "original")
	})

	t.Run("multiple paths are independent", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.WriteSecret("secret/data/app1", map[string]interface{}{"ENV": "prod"}))
		requireNoError(t, m.WriteSecret("secret/data/app2", map[string]interface{}{"ENV": "staging"}))

		d1, _ := m.ReadSecret("secret/data/app1")
		d2, _ := m.ReadSecret("secret/data/app2")
		assertMapValue(t, d1, "ENV", "prod")
		assertMapValue(t, d2, "ENV", "staging")
	})

	t.Run("write empty map is valid", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{}))

		data, err := m.ReadSecret(testSecretPath)
		requireNoError(t, err)
		if data == nil {
			t.Error("expected non-nil empty map")
		}
		if len(data) != 0 {
			t.Errorf("expected empty map, got %d entries", len(data))
		}
	})

	t.Run("GetSecrets returns internal state for assertions", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"K": "V"}))

		raw := m.GetSecrets(testSecretPath)
		if raw == nil || raw["K"] != "V" {
			t.Errorf("GetSecrets should return stored data, got %v", raw)
		}
	})

	t.Run("GetSecrets returns nil for nonexistent path", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		if m.GetSecrets("nonexistent") != nil {
			t.Error("expected nil for nonexistent path")
		}
	})
}
