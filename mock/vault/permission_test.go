package vault

import (
	"errors"
	"testing"

	"github.com/eliasmeireles/envvault"
)

func TestPermissionPresets(t *testing.T) {
	t.Run("FullPermission grants all", func(t *testing.T) {
		p := envvault.FullPermission()
		if !p.Read || !p.Write || !p.Delete {
			t.Errorf("FullPermission should grant all, got %+v", p)
		}
	})

	t.Run("ReadOnlyPermission grants only read", func(t *testing.T) {
		p := envvault.ReadOnlyPermission()
		if !p.Read {
			t.Error("ReadOnlyPermission should grant read")
		}
		if p.Write {
			t.Error("ReadOnlyPermission should deny write")
		}
		if p.Delete {
			t.Error("ReadOnlyPermission should deny delete")
		}
	})
}

func TestReadOnlyDeniesAllWrites(t *testing.T) {
	m := mustNew(t, envvault.ReadOnlyPermission())
	data := map[string]interface{}{"k": "v"}

	t.Run("WriteSecret denied", func(t *testing.T) {
		requirePermissionDenied(t, m.WriteSecret("p", data))
	})
	t.Run("PutPolicy denied", func(t *testing.T) {
		requirePermissionDenied(t, m.PutPolicy("p", "r"))
	})
	t.Run("DeletePolicy denied", func(t *testing.T) {
		requirePermissionDenied(t, m.DeletePolicy("p"))
	})
	t.Run("EnableAuth denied", func(t *testing.T) {
		requirePermissionDenied(t, m.EnableAuth("p", "t", "d"))
	})
	t.Run("DisableAuth denied", func(t *testing.T) {
		requirePermissionDenied(t, m.DisableAuth("p"))
	})
	t.Run("MountEngine denied", func(t *testing.T) {
		requirePermissionDenied(t, m.MountEngine("p", "t", "d", nil))
	})
	t.Run("UnmountEngine denied", func(t *testing.T) {
		requirePermissionDenied(t, m.UnmountEngine("p"))
	})
	t.Run("Write denied", func(t *testing.T) {
		requirePermissionDenied(t, m.Write("p", data))
	})
	t.Run("Delete denied", func(t *testing.T) {
		requirePermissionDenied(t, m.Delete("p"))
	})
}

func TestReadOnlyAllowsReads(t *testing.T) {
	m := mustNew(t, envvault.ReadOnlyPermission())

	t.Run("ReadSecret allowed", func(t *testing.T) {
		_, err := m.ReadSecret("any/path")
		requireNoError(t, err)
	})
	t.Run("ListPolicies allowed", func(t *testing.T) {
		_, err := m.ListPolicies()
		requireNoError(t, err)
	})
	t.Run("GetPolicy returns not found not permission denied", func(t *testing.T) {
		_, err := m.GetPolicy("nonexistent")
		requireError(t, err)
		// Should be "not found", not "permission denied"
		if errors.Is(err, envvault.ErrPermissionDenied) {
			t.Error("expected not-found error, not permission denied")
		}
	})
	t.Run("ListAuth allowed", func(t *testing.T) {
		_, err := m.ListAuth()
		requireNoError(t, err)
	})
	t.Run("ListEngines allowed", func(t *testing.T) {
		_, err := m.ListEngines()
		requireNoError(t, err)
	})
	t.Run("Read returns not found not permission denied", func(t *testing.T) {
		_, err := m.Read("nonexistent")
		requireError(t, err)
		if errors.Is(err, envvault.ErrPermissionDenied) {
			t.Error("expected not-found error, not permission denied")
		}
	})
	t.Run("List allowed", func(t *testing.T) {
		_, err := m.List("prefix/")
		requireNoError(t, err)
	})
}

func TestNoReadPermissionDeniesReads(t *testing.T) {
	m := mustNew(t, envvault.Permission{Read: false, Write: true, Delete: true})

	t.Run("ReadSecret denied", func(t *testing.T) {
		_, err := m.ReadSecret("p")
		requirePermissionDenied(t, err)
	})
	t.Run("ListPolicies denied", func(t *testing.T) {
		_, err := m.ListPolicies()
		requirePermissionDenied(t, err)
	})
	t.Run("GetPolicy denied", func(t *testing.T) {
		_, err := m.GetPolicy("p")
		requirePermissionDenied(t, err)
	})
	t.Run("ListAuth denied", func(t *testing.T) {
		_, err := m.ListAuth()
		requirePermissionDenied(t, err)
	})
	t.Run("ListEngines denied", func(t *testing.T) {
		_, err := m.ListEngines()
		requirePermissionDenied(t, err)
	})
	t.Run("Read denied", func(t *testing.T) {
		_, err := m.Read("p")
		requirePermissionDenied(t, err)
	})
	t.Run("List denied", func(t *testing.T) {
		_, err := m.List("p")
		requirePermissionDenied(t, err)
	})
}

func TestWriteNoDeletePermission(t *testing.T) {
	m := mustNew(t, envvault.Permission{Read: true, Write: true, Delete: false})

	t.Run("write operations succeed", func(t *testing.T) {
		requireNoError(t, m.WriteSecret(testSecretPath, map[string]interface{}{"k": "v"}))
		requireNoError(t, m.PutPolicy(testPolicyName, "rules"))
		requireNoError(t, m.EnableAuth(testAuthPath, testAuthType, ""))
		requireNoError(t, m.MountEngine(testEnginePath, testEngineType, "", nil))
		requireNoError(t, m.Write(testRolePath, map[string]interface{}{"p": "1"}))
	})

	t.Run("delete operations denied", func(t *testing.T) {
		requirePermissionDenied(t, m.DeletePolicy(testPolicyName))
		requirePermissionDenied(t, m.DisableAuth(testAuthPath))
		requirePermissionDenied(t, m.UnmountEngine(testEnginePath))
		requirePermissionDenied(t, m.Delete(testRolePath))
	})

	t.Run("read operations succeed", func(t *testing.T) {
		data, err := m.ReadSecret(testSecretPath)
		requireNoError(t, err)
		if data["k"] != "v" {
			t.Errorf("expected k=v, got %v", data["k"])
		}
	})
}
