package vault

import (
	"testing"

	"github.com/eliasmeireles/envvault"
)

func TestEngineManager(t *testing.T) {
	t.Run("mount and list engine", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		opts := map[string]string{"version": "2"}
		requireNoError(t, m.MountEngine(testEnginePath, testEngineType, "KV v2", opts))

		engines, err := m.ListEngines()
		requireNoError(t, err)
		eng, ok := engines[testEnginePath]
		if !ok {
			t.Fatalf("expected engine at %q", testEnginePath)
		}
		if eng.Type != testEngineType {
			t.Errorf("expected type %q, got %q", testEngineType, eng.Type)
		}
		if eng.Description != "KV v2" {
			t.Errorf("expected description 'KV v2', got %q", eng.Description)
		}
		if eng.Options["version"] != "2" {
			t.Errorf("expected version '2', got %q", eng.Options["version"])
		}
	})

	t.Run("mount with nil options", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.MountEngine("transit", "transit", "Encryption", nil))

		engines, _ := m.ListEngines()
		if engines["transit"].Type != "transit" {
			t.Error("expected transit engine")
		}
	})

	t.Run("mount duplicate path returns error", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.MountEngine(testEnginePath, testEngineType, "", nil))
		err := m.MountEngine(testEnginePath, "pki", "", nil)
		requireError(t, err)
	})

	t.Run("mount multiple engines at different paths", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.MountEngine("kv", "kv", "", nil))
		requireNoError(t, m.MountEngine("pki", "pki", "", nil))
		requireNoError(t, m.MountEngine("transit", "transit", "", nil))

		engines, err := m.ListEngines()
		requireNoError(t, err)
		if len(engines) != 3 {
			t.Fatalf("expected 3 engines, got %d", len(engines))
		}
	})

	t.Run("unmount engine removes it", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.MountEngine(testEnginePath, testEngineType, "", nil))
		requireNoError(t, m.UnmountEngine(testEnginePath))

		engines, err := m.ListEngines()
		requireNoError(t, err)
		if _, ok := engines[testEnginePath]; ok {
			t.Error("expected engine to be unmounted")
		}
	})

	t.Run("unmount nonexistent engine returns error", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		err := m.UnmountEngine("nonexistent")
		requireError(t, err)
	})

	t.Run("unmount does not affect other engines", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.MountEngine("keep", "kv", "", nil))
		requireNoError(t, m.MountEngine("remove", "pki", "", nil))
		requireNoError(t, m.UnmountEngine("remove"))

		engines, _ := m.ListEngines()
		if _, ok := engines["keep"]; !ok {
			t.Error("expected 'keep' engine to remain")
		}
		if len(engines) != 1 {
			t.Errorf("expected 1 engine, got %d", len(engines))
		}
	})

	t.Run("list engines on empty vault returns empty map", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		engines, err := m.ListEngines()
		requireNoError(t, err)
		if len(engines) != 0 {
			t.Errorf("expected empty map, got %v", engines)
		}
	})

	t.Run("re-mount after unmount succeeds", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.MountEngine(testEnginePath, "kv", "", nil))
		requireNoError(t, m.UnmountEngine(testEnginePath))
		requireNoError(t, m.MountEngine(testEnginePath, "pki", "PKI", nil))

		engines, _ := m.ListEngines()
		if engines[testEnginePath].Type != "pki" {
			t.Error("expected re-mounted engine to have new type")
		}
	})

	t.Run("GetEngines returns copy for assertions", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.MountEngine("test", "kv", "Test", map[string]string{"version": "1"}))

		engines := m.GetEngines()
		if len(engines) != 1 {
			t.Fatalf("expected 1 engine, got %d", len(engines))
		}
		if engines["test"].Options["version"] != "1" {
			t.Error("unexpected engine options")
		}
	})
}
