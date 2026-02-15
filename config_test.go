package envvault

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testVaultAddr    = "http://localhost:8200"
	testRoleIDFile   = "/vault/custom/role_id"
	testSecretIDFile = "/vault/custom/secret_id"
	testAppName      = "test-app"
	testK8sRole      = "my-app"
)

func TestConfigFromEnvAppRole(t *testing.T) {
	t.Run("given AppRole env vars then auto-detects approle method", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultRoleIDFile, testRoleIDFile)
		t.Setenv(EnvVaultSecretIDFile, testSecretIDFile)
		t.Setenv(EnvVaultAppName, testAppName)

		cfg, err := ConfigFromEnv()

		require.NoError(t, err)
		assert.Equal(t, AuthMethodAppRole, cfg.AuthMethod)
		assert.Equal(t, testVaultAddr, cfg.VaultAddr)
		assert.Equal(t, testRoleIDFile, cfg.RoleIDFile)
		assert.Equal(t, testSecretIDFile, cfg.SecretIDFile)
		assert.Equal(t, testAppName, cfg.AppName)
	})

	t.Run("given missing secret_id file then returns error", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultRoleIDFile, testRoleIDFile)
		t.Setenv(EnvVaultAppName, testAppName)

		_, err := ConfigFromEnv()

		require.Error(t, err)
		assert.Contains(t, err.Error(), EnvVaultSecretIDFile)
	})
}

func TestConfigFromEnvKubernetes(t *testing.T) {
	t.Run("given K8s role env var then auto-detects kubernetes method", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultK8sRole, testK8sRole)
		t.Setenv(EnvVaultAppName, testAppName)

		cfg, err := ConfigFromEnv()

		require.NoError(t, err)
		assert.Equal(t, AuthMethodKubernetes, cfg.AuthMethod)
		assert.Equal(t, testK8sRole, cfg.K8sRole)
		assert.Equal(t, defaultK8sMountPath, cfg.K8sMountPath)
		assert.Equal(t, defaultSATokenPath, cfg.SATokenPath)
	})

	t.Run("given custom mount path and token path then uses them", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultK8sRole, testK8sRole)
		t.Setenv(EnvVaultAppName, testAppName)
		t.Setenv(EnvVaultK8sMountPath, "auth/k8s-custom")
		t.Setenv(EnvVaultSATokenPath, "/custom/token")

		cfg, err := ConfigFromEnv()

		require.NoError(t, err)
		assert.Equal(t, "auth/k8s-custom", cfg.K8sMountPath)
		assert.Equal(t, "/custom/token", cfg.SATokenPath)
	})
}

func TestConfigFromEnvExplicitMethod(t *testing.T) {
	t.Run("given explicit kubernetes method then uses it", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultAuthMethod, "kubernetes")
		t.Setenv(EnvVaultK8sRole, testK8sRole)
		t.Setenv(EnvVaultAppName, testAppName)

		cfg, err := ConfigFromEnv()

		require.NoError(t, err)
		assert.Equal(t, AuthMethodKubernetes, cfg.AuthMethod)
	})

	t.Run("given explicit approle method then uses it", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultAuthMethod, "approle")
		t.Setenv(EnvVaultRoleIDFile, testRoleIDFile)
		t.Setenv(EnvVaultSecretIDFile, testSecretIDFile)
		t.Setenv(EnvVaultAppName, testAppName)

		cfg, err := ConfigFromEnv()

		require.NoError(t, err)
		assert.Equal(t, AuthMethodAppRole, cfg.AuthMethod)
	})
}

func TestConfigFromEnvValidation(t *testing.T) {
	t.Run("given missing vault addr then returns error", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, "")
		t.Setenv(EnvVaultRoleIDFile, testRoleIDFile)
		t.Setenv(EnvVaultSecretIDFile, testSecretIDFile)
		t.Setenv(EnvVaultAppName, testAppName)

		_, err := ConfigFromEnv()

		require.Error(t, err)
		assert.Contains(t, err.Error(), EnvVaultAddr)
	})

	t.Run("given missing app name then returns error", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultRoleIDFile, testRoleIDFile)
		t.Setenv(EnvVaultSecretIDFile, testSecretIDFile)

		_, err := ConfigFromEnv()

		require.Error(t, err)
		assert.Contains(t, err.Error(), EnvVaultAppName)
	})

	t.Run("given no auth env vars but $HOME/.vault-token exists then uses token method", func(t *testing.T) {
		tmpHome := t.TempDir()
		require.NoError(t, os.WriteFile(tmpHome+"/.vault-token", []byte("s.test-token"), 0600))
		t.Setenv("HOME", tmpHome)
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultAppName, testAppName)

		cfg, err := ConfigFromEnv()

		require.NoError(t, err)
		assert.Equal(t, AuthMethodToken, cfg.AuthMethod)
	})

	t.Run("given no auth env vars then returns error", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultAppName, testAppName)
		// Override HOME so $HOME/.vault-token fallback doesn't kick in
		t.Setenv("HOME", t.TempDir())

		_, err := ConfigFromEnv()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "unable to detect auth method")
	})
}
