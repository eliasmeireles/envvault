package vault

import (
	"testing"

	"github.com/eliasmeireles/envvault"
)

func TestPolicyManager(t *testing.T) {
	t.Run("put and get policy", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.PutPolicy(testPolicyName, testPolicyRules))

		rules, err := m.GetPolicy(testPolicyName)
		requireNoError(t, err)
		if rules != testPolicyRules {
			t.Errorf("expected rules %q, got %q", testPolicyRules, rules)
		}
	})

	t.Run("put overwrites existing policy", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.PutPolicy(testPolicyName, "old rules"))
		requireNoError(t, m.PutPolicy(testPolicyName, "new rules"))

		rules, err := m.GetPolicy(testPolicyName)
		requireNoError(t, err)
		if rules != "new rules" {
			t.Errorf("expected 'new rules', got %q", rules)
		}
	})

	t.Run("get nonexistent policy returns error", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		_, err := m.GetPolicy("nonexistent")
		requireError(t, err)
	})

	t.Run("list policies returns all names", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.PutPolicy("pol-a", "rules-a"))
		requireNoError(t, m.PutPolicy("pol-b", "rules-b"))
		requireNoError(t, m.PutPolicy("pol-c", "rules-c"))

		names, err := m.ListPolicies()
		requireNoError(t, err)
		if len(names) != 3 {
			t.Fatalf("expected 3 policies, got %d", len(names))
		}

		found := map[string]bool{}
		for _, n := range names {
			found[n] = true
		}
		for _, expected := range []string{"pol-a", "pol-b", "pol-c"} {
			if !found[expected] {
				t.Errorf("expected policy %q in list", expected)
			}
		}
	})

	t.Run("list policies on empty vault returns empty slice", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		names, err := m.ListPolicies()
		requireNoError(t, err)
		if len(names) != 0 {
			t.Errorf("expected empty list, got %v", names)
		}
	})

	t.Run("delete policy removes it", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.PutPolicy(testPolicyName, testPolicyRules))
		requireNoError(t, m.DeletePolicy(testPolicyName))

		_, err := m.GetPolicy(testPolicyName)
		requireError(t, err)
	})

	t.Run("delete nonexistent policy returns error", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		err := m.DeletePolicy("nonexistent")
		requireError(t, err)
	})

	t.Run("delete does not affect other policies", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.PutPolicy("keep", "keep-rules"))
		requireNoError(t, m.PutPolicy("remove", "remove-rules"))
		requireNoError(t, m.DeletePolicy("remove"))

		rules, err := m.GetPolicy("keep")
		requireNoError(t, err)
		if rules != "keep-rules" {
			t.Errorf("expected 'keep-rules', got %q", rules)
		}
	})

	t.Run("GetPolicies returns all stored policies", func(t *testing.T) {
		m := mustNew(t, envvault.FullPermission())

		requireNoError(t, m.PutPolicy("a", "rules-a"))
		requireNoError(t, m.PutPolicy("b", "rules-b"))

		pols := m.GetPolicies()
		if len(pols) != 2 {
			t.Fatalf("expected 2 policies, got %d", len(pols))
		}
		if pols["a"] != "rules-a" || pols["b"] != "rules-b" {
			t.Errorf("unexpected policies: %v", pols)
		}
	})
}
