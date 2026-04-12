package envvault

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewClient(t *testing.T) {
	t.Run("given valid AppRole config then returns client", func(t *testing.T) {
		cfg := Config{
			VaultAddr:    testVaultAddr,
			AppName:      testAppName,
			AuthMethod:   AuthMethodAppRole,
			RoleIDFile:   testRoleIDFile,
			SecretIDFile: testSecretIDFile,
		}

		client := NewClient(cfg)

		require.NotNil(t, client)
		assert.Equal(t, cfg, client.config)
	})

	t.Run("given valid Kubernetes config then returns client", func(t *testing.T) {
		cfg := Config{
			VaultAddr:    testVaultAddr,
			AppName:      testAppName,
			AuthMethod:   AuthMethodKubernetes,
			K8sRole:      testK8sRole,
			K8sMountPath: defaultK8sMountPath,
			SATokenPath:  defaultSATokenPath,
		}

		client := NewClient(cfg)

		require.NotNil(t, client)
		assert.Equal(t, AuthMethodKubernetes, client.config.AuthMethod)
	})
}

func TestNewClientFromEnv(t *testing.T) {
	t.Run("given AppRole env vars then returns client", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultRoleIDFile, testRoleIDFile)
		t.Setenv(EnvVaultSecretIDFile, testSecretIDFile)
		t.Setenv(EnvVaultAppName, testAppName)

		client, err := NewClientFromEnv()

		require.NoError(t, err)
		require.NotNil(t, client)
		assert.Equal(t, AuthMethodAppRole, client.config.AuthMethod)
	})

	t.Run("given K8s env vars then returns client", func(t *testing.T) {
		t.Setenv(EnvVaultAddr, testVaultAddr)
		t.Setenv(EnvVaultK8sRole, testK8sRole)
		t.Setenv(EnvVaultAppName, testAppName)

		client, err := NewClientFromEnv()

		require.NoError(t, err)
		require.NotNil(t, client)
		assert.Equal(t, AuthMethodKubernetes, client.config.AuthMethod)
	})

	t.Run("given missing env vars then returns error", func(t *testing.T) {
		client, err := NewClientFromEnv()

		require.Error(t, err)
		assert.Nil(t, client)
	})
}

func TestAuthenticateUnsupportedMethod(t *testing.T) {
	t.Run("given unsupported auth method then returns error", func(t *testing.T) {
		client := NewClient(Config{
			VaultAddr:  testVaultAddr,
			AppName:    testAppName,
			AuthMethod: "invalid",
		})

		err := client.Authenticate()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "unsupported auth method")
	})
}

func TestAuthenticateAppRoleFileErrors(t *testing.T) {
	t.Run("given missing role_id file then returns error", func(t *testing.T) {
		client := NewClient(Config{
			VaultAddr:    testVaultAddr,
			AppName:      testAppName,
			AuthMethod:   AuthMethodAppRole,
			RoleIDFile:   "/nonexistent/role_id",
			SecretIDFile: "/nonexistent/secret_id",
		})

		err := client.Authenticate()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to read role_id")
	})

	t.Run("given missing secret_id file then returns error", func(t *testing.T) {
		dir := t.TempDir()
		roleIDPath := filepath.Join(dir, "role_id")
		require.NoError(t, os.WriteFile(roleIDPath, []byte("test-role-id"), 0644))

		client := NewClient(Config{
			VaultAddr:    testVaultAddr,
			AppName:      testAppName,
			AuthMethod:   AuthMethodAppRole,
			RoleIDFile:   roleIDPath,
			SecretIDFile: "/nonexistent/secret_id",
		})

		err := client.Authenticate()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to read secret_id")
	})
}

func TestAuthenticateKubernetesFileErrors(t *testing.T) {
	t.Run("given missing SA token file then returns error", func(t *testing.T) {
		client := NewClient(Config{
			VaultAddr:    testVaultAddr,
			AppName:      testAppName,
			AuthMethod:   AuthMethodKubernetes,
			K8sRole:      testK8sRole,
			K8sMountPath: defaultK8sMountPath,
			SATokenPath:  "/nonexistent/token",
		})

		err := client.Authenticate()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "failed to read service account token")
	})
}

func TestReadFileContent(t *testing.T) {
	t.Run("given valid file then returns trimmed content", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "test_file")
		require.NoError(t, os.WriteFile(path, []byte("  some-value  \n"), 0644))

		content, err := readFileContent(path)

		require.NoError(t, err)
		assert.Equal(t, "some-value", content)
	})

	t.Run("given nonexistent file then returns error", func(t *testing.T) {
		_, err := readFileContent("/nonexistent/path")

		require.Error(t, err)
	})
}

func TestResolveEnvsWithoutAuth(t *testing.T) {
	t.Run("given not authenticated then returns error", func(t *testing.T) {
		client := NewClient(Config{
			VaultAddr:  testVaultAddr,
			AppName:    testAppName,
			AuthMethod: AuthMethodAppRole,
		})

		_, err := client.ResolveEnvs()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "not authenticated")
	})
}

func TestResolveSecretPath(t *testing.T) {
	t.Run("given argument path then uses it", func(t *testing.T) {
		client := NewClient(Config{AppName: testAppName})

		path := client.resolveSecretPath("custom/path/to/secrets")

		assert.Equal(t, "custom/path/to/secrets", path)
	})

	t.Run("given VAULT_SECRET_PATH env then uses it", func(t *testing.T) {
		t.Setenv(EnvVaultSecretPath, "env/path/to/secrets")
		client := NewClient(Config{AppName: testAppName})

		path := client.resolveSecretPath()

		assert.Equal(t, "env/path/to/secrets", path)
	})

	t.Run("given argument and VAULT_SECRET_PATH env then argument takes precedence", func(t *testing.T) {
		t.Setenv(EnvVaultSecretPath, "env/path/to/secrets")
		client := NewClient(Config{AppName: testAppName})

		path := client.resolveSecretPath("arg/path/to/secrets")

		assert.Equal(t, "arg/path/to/secrets", path)
	})

	t.Run("given no override then uses default app name path", func(t *testing.T) {
		client := NewClient(Config{AppName: testAppName})

		path := client.resolveSecretPath()

		assert.Equal(t, "secret/data/services/"+testAppName+"/config", path)
	})

	t.Run("given empty string argument then falls back to env then default", func(t *testing.T) {
		client := NewClient(Config{AppName: testAppName})

		path := client.resolveSecretPath("")

		assert.Equal(t, "secret/data/services/"+testAppName+"/config", path)
	})
}
