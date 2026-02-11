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
)

func TestConfigFromEnv(t *testing.T) {
	t.Run("givenAllEnvVarsSetThenReturnConfig", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultRoleIDFile, testRoleIDFile)
		t.Setenv(EnvVaultSecretIDFile, testSecretIDFile)
		t.Setenv(EnvVaultAppName, testAppName)

		cfg, err := ConfigFromEnv()

		require.NoError(t, err)
		assert.Equal(t, testVaultAddr, cfg.VaultAddr)
		assert.Equal(t, testRoleIDFile, cfg.RoleIDFile)
		assert.Equal(t, testSecretIDFile, cfg.SecretIDFile)
		assert.Equal(t, testAppName, cfg.AppName)
	})

	t.Run("givenMissingVaultAddrThenReturnError", func(t *testing.T) {
		os.Unsetenv(EnvVaultAddr)
		t.Setenv(EnvVaultRoleIDFile, testRoleIDFile)
		t.Setenv(EnvVaultSecretIDFile, testSecretIDFile)
		t.Setenv(EnvVaultAppName, testAppName)

		_, err := ConfigFromEnv()

		require.Error(t, err)
		assert.Contains(t, err.Error(), EnvVaultAddr)
	})

	t.Run("givenMissingRoleIDFileThenReturnError", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		os.Unsetenv(EnvVaultRoleIDFile)
		t.Setenv(EnvVaultSecretIDFile, testSecretIDFile)
		t.Setenv(EnvVaultAppName, testAppName)

		_, err := ConfigFromEnv()

		require.Error(t, err)
		assert.Contains(t, err.Error(), EnvVaultRoleIDFile)
	})

	t.Run("givenMissingSecretIDFileThenReturnError", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultRoleIDFile, testRoleIDFile)
		os.Unsetenv(EnvVaultSecretIDFile)
		t.Setenv(EnvVaultAppName, testAppName)

		_, err := ConfigFromEnv()

		require.Error(t, err)
		assert.Contains(t, err.Error(), EnvVaultSecretIDFile)
	})

	t.Run("givenMissingAppNameThenReturnError", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultRoleIDFile, testRoleIDFile)
		t.Setenv(EnvVaultSecretIDFile, testSecretIDFile)
		os.Unsetenv(EnvVaultAppName)

		_, err := ConfigFromEnv()

		require.Error(t, err)
		assert.Contains(t, err.Error(), EnvVaultAppName)
	})
}
