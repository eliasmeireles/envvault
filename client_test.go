package envvault

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewClient(t *testing.T) {
	t.Run("givenValidConfigThenReturnClient", func(t *testing.T) {
		cfg := Config{
			VaultAddr:    testVaultAddr,
			RoleIDFile:   testRoleIDFile,
			SecretIDFile: testSecretIDFile,
			AppName:      testAppName,
		}

		client := NewClient(cfg)

		require.NotNil(t, client)
		assert.Equal(t, cfg, client.config)
	})
}

func TestNewClientFromEnv(t *testing.T) {
	t.Run("givenAllEnvVarsSetThenReturnClient", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultRoleIDFile, testRoleIDFile)
		t.Setenv(EnvVaultSecretIDFile, testSecretIDFile)
		t.Setenv(EnvVaultAppName, testAppName)

		client, err := NewClientFromEnv()

		require.NoError(t, err)
		require.NotNil(t, client)
	})

	t.Run("givenMissingEnvVarsThenReturnError", func(t *testing.T) {
		os.Unsetenv(EnvVaultAddr)

		client, err := NewClientFromEnv()

		require.Error(t, err)
		assert.Nil(t, client)
	})
}

func TestReadFileContent(t *testing.T) {
	t.Run("givenValidFileThenReturnTrimmedContent", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "test_file")
		require.NoError(t, os.WriteFile(path, []byte("  some-value  \n"), 0644))

		content, err := readFileContent(path)

		require.NoError(t, err)
		assert.Equal(t, "some-value", content)
	})

	t.Run("givenNonExistentFileThenReturnError", func(t *testing.T) {
		_, err := readFileContent("/nonexistent/path")

		require.Error(t, err)
	})
}

func TestResolveEnvsWithoutAuth(t *testing.T) {
	t.Run("givenNotAuthenticatedThenReturnError", func(t *testing.T) {
		client := NewClient(Config{
			VaultAddr:    testVaultAddr,
			RoleIDFile:   "/tmp/role_id",
			SecretIDFile: "/tmp/secret_id",
			AppName:      testAppName,
		})

		_, err := client.ResolveEnvs()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "not authenticated")
	})
}
