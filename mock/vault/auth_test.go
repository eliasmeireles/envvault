package vault

import (
	"testing"

	"github.com/eliasmeireles/envvault"
)

func TestAuthManager(t *testing.T) {
	t.Run("enable and list auth method", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.EnableAuth(testAuthPath, testAuthType, "K8s production"))

		auths, err := m.ListAuth()
		requireNoError(t, err)
		a, ok := auths[testAuthPath]
		if !ok {
			t.Fatalf("expected auth at %q", testAuthPath)
		}
		if a.Type != testAuthType {
			t.Errorf("expected type %q, got %q", testAuthType, a.Type)
		}
		if a.Description != "K8s production" {
			t.Errorf("expected description 'K8s production', got %q", a.Description)
		}
	})

	t.Run("enable duplicate path returns error", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.EnableAuth(testAuthPath, testAuthType, "first"))
		err := m.EnableAuth(testAuthPath, testAuthType, "second")
		requireError(t, err)
	})

	t.Run("enable multiple auth methods at different paths", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.EnableAuth("k8s-prod", "kubernetes", "Prod"))
		requireNoError(t, m.EnableAuth("k8s-staging", "kubernetes", "Staging"))
		requireNoError(t, m.EnableAuth("approle", "approle", "CI"))

		auths, err := m.ListAuth()
		requireNoError(t, err)
		if len(auths) != 3 {
			t.Fatalf("expected 3 auth methods, got %d", len(auths))
		}
	})

	t.Run("disable auth method removes it", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.EnableAuth(testAuthPath, testAuthType, ""))
		requireNoError(t, m.DisableAuth(testAuthPath))

		auths, err := m.ListAuth()
		requireNoError(t, err)
		if _, ok := auths[testAuthPath]; ok {
			t.Error("expected auth to be disabled")
		}
	})

	t.Run("disable nonexistent auth returns error", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		err := m.DisableAuth("nonexistent")
		requireError(t, err)
	})

	t.Run("disable does not affect other auth methods", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.EnableAuth("keep", "kubernetes", "Keep"))
		requireNoError(t, m.EnableAuth("remove", "approle", "Remove"))
		requireNoError(t, m.DisableAuth("remove"))

		auths, err := m.ListAuth()
		requireNoError(t, err)
		if _, ok := auths["keep"]; !ok {
			t.Error("expected 'keep' auth to remain")
		}
		if len(auths) != 1 {
			t.Errorf("expected 1 auth method, got %d", len(auths))
		}
	})

	t.Run("list auth on empty vault returns empty map", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		auths, err := m.ListAuth()
		requireNoError(t, err)
		if len(auths) != 0 {
			t.Errorf("expected empty map, got %v", auths)
		}
	})

	t.Run("re-enable after disable succeeds", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.EnableAuth(testAuthPath, testAuthType, "v1"))
		requireNoError(t, m.DisableAuth(testAuthPath))
		requireNoError(t, m.EnableAuth(testAuthPath, "approle", "v2"))

		auths, _ := m.ListAuth()
		if auths[testAuthPath].Type != "approle" {
			t.Error("expected re-enabled auth to have new type")
		}
	})

	t.Run("GetAuths returns copy for assertions", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.EnableAuth("test", "userpass", "Users"))

		auths := m.GetAuths()
		if len(auths) != 1 {
			t.Fatalf("expected 1 auth, got %d", len(auths))
		}
		if auths["test"].Type != "userpass" {
			t.Error("unexpected auth type")
		}
	})
}
