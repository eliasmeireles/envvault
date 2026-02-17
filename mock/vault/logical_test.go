package vault

import (
	"sort"
	"testing"

	"github.com/eliasmeireles/envvault"
)

func TestLogicalWriter(t *testing.T) {
	t.Run("write and read data", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.Write(testRolePath, map[string]interface{}{
			"policies": testPolicyName,
			"ttl":      "1h",
		}))

		data, err := m.Read(testRolePath)
		requireNoError(t, err)
		assertMapValue(t, data, "policies", testPolicyName)
		assertMapValue(t, data, "ttl", "1h")
	})

	t.Run("write overwrites existing data", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.Write(testRolePath, map[string]interface{}{"v": "1"}))
		requireNoError(t, m.Write(testRolePath, map[string]interface{}{"v": "2"}))

		data, _ := m.Read(testRolePath)
		assertMapValue(t, data, "v", "2")
	})

	t.Run("read nonexistent path returns error", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		_, err := m.Read("nonexistent/path")
		requireError(t, err)
	})

	t.Run("read returns copy isolation", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.Write(testRolePath, map[string]interface{}{"k": "original"}))

		d1, _ := m.Read(testRolePath)
		d1["k"] = "mutated"

		d2, _ := m.Read(testRolePath)
		assertMapValue(t, d2, "k", "original")
	})

	t.Run("write returns copy isolation", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		original := map[string]interface{}{"k": "original"}
		requireNoError(t, m.Write(testRolePath, original))
		original["k"] = "mutated"

		data, _ := m.Read(testRolePath)
		assertMapValue(t, data, "k", "original")
	})

	t.Run("delete removes data", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.Write(testRolePath, map[string]interface{}{"k": "v"}))
		requireNoError(t, m.Delete(testRolePath))

		_, err := m.Read(testRolePath)
		requireError(t, err)
	})

	t.Run("delete nonexistent path returns error", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		err := m.Delete("nonexistent")
		requireError(t, err)
	})

	t.Run("delete does not affect other paths", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.Write("path/a", map[string]interface{}{"a": "1"}))
		requireNoError(t, m.Write("path/b", map[string]interface{}{"b": "2"}))
		requireNoError(t, m.Delete("path/a"))

		_, err := m.Read("path/b")
		requireNoError(t, err)
	})

	t.Run("list returns keys matching prefix", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.Write("auth/k8s/role/ci", map[string]interface{}{"p": "1"}))
		requireNoError(t, m.Write("auth/k8s/role/admin", map[string]interface{}{"p": "2"}))
		requireNoError(t, m.Write("auth/approle/role/ci", map[string]interface{}{"p": "3"}))

		keys, err := m.List("auth/k8s/role/")
		requireNoError(t, err)

		strKeys := make([]string, len(keys))
		for i, k := range keys {
			strKeys[i] = k.(string)
		}
		sort.Strings(strKeys)

		if len(strKeys) != 2 {
			t.Fatalf("expected 2 keys, got %d: %v", len(strKeys), strKeys)
		}
		if strKeys[0] != "admin" || strKeys[1] != "ci" {
			t.Errorf("expected [admin, ci], got %v", strKeys)
		}
	})

	t.Run("list with no matches returns nil", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		keys, err := m.List("nonexistent/prefix/")
		requireNoError(t, err)
		if keys != nil {
			t.Errorf("expected nil, got %v", keys)
		}
	})

	t.Run("list does not match exact path", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.Write("auth/k8s/role/ci", map[string]interface{}{"p": "1"}))

		// Exact path should not be returned (prefix must be shorter)
		keys, err := m.List("auth/k8s/role/ci")
		requireNoError(t, err)
		if len(keys) != 0 {
			t.Errorf("expected no keys for exact match, got %v", keys)
		}
	})

	t.Run("multiple paths are independent", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.Write("path/a", map[string]interface{}{"env": "prod"}))
		requireNoError(t, m.Write("path/b", map[string]interface{}{"env": "staging"}))

		d1, _ := m.Read("path/a")
		d2, _ := m.Read("path/b")
		assertMapValue(t, d1, "env", "prod")
		assertMapValue(t, d2, "env", "staging")
	})

	t.Run("GetLogical returns internal state for assertions", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.Write(testRolePath, map[string]interface{}{"k": "v"}))

		raw := m.GetLogical(testRolePath)
		if raw == nil || raw["k"] != "v" {
			t.Errorf("GetLogical should return stored data, got %v", raw)
		}
	})

	t.Run("GetLogical returns nil for nonexistent path", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		if m.GetLogical("nonexistent") != nil {
			t.Error("expected nil for nonexistent path")
		}
	})
}
