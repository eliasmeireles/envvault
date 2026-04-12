package envvault

import (
	"fmt"
	"os"
	"strings"

	"github.com/hashicorp/vault/api"
)

const (
	errNotAuthenticated  = "not authenticated, call Authenticate() first"
	errCreateVaultClient = "failed to create vault client: %w"
)

// Client provides methods to authenticate with Vault and resolve environment variables.
type Client struct {
	config     Config
	vaultToken string
}

// NewClient creates a new envvault Client from the given Config.
func NewClient(config Config) *Client {
	return &Client{config: config}
}

// NewClientFromEnv creates a new envvault Client by reading configuration from environment variables.
func NewClientFromEnv() (*Client, error) {
	cfg, err := ConfigFromEnv()
	if err != nil {
		return nil, fmt.Errorf("failed to load envvault config: %w", err)
	}
	return NewClient(cfg), nil
}

// Authenticate performs login against Vault using the configured auth method and stores the resulting token.
func (c *Client) Authenticate() error {
	switch c.config.AuthMethod {
	case AuthMethodToken:
		return c.authenticateToken()
	case AuthMethodKubernetes:
		return c.authenticateKubernetes()
	case AuthMethodAppRole:
		return c.authenticateAppRole()
	default:
		return fmt.Errorf("unsupported auth method: %s", c.config.AuthMethod)
	}
}

func (c *Client) authenticateToken() error {
	token := os.Getenv(EnvVaultToken)
	if token == "" {
		// Fallback: try $HOME/.vault-token
		if path := HomeVaultTokenPath(); path != "" {
			fileToken, err := readFileContent(path)
			if err == nil && fileToken != "" {
				token = fileToken
			}
		}
	}
	if token == "" {
		return fmt.Errorf("no vault token found: set %s or run 'vault login' to create %s",
			EnvVaultToken, HomeVaultTokenPath())
	}
	c.vaultToken = token
	return nil
}

func (c *Client) authenticateAppRole() error {
	roleID := c.config.RoleID
	if roleID == "" {
		var err error
		roleID, err = readFileContent(c.config.RoleIDFile)
		if err != nil {
			return fmt.Errorf("failed to read role_id from %s: %w", c.config.RoleIDFile, err)
		}
	}

	secretID := c.config.SecretID
	if secretID == "" {
		var err error
		secretID, err = readFileContent(c.config.SecretIDFile)
		if err != nil {
			return fmt.Errorf("failed to read secret_id from %s: %w", c.config.SecretIDFile, err)
		}
	}

	vaultClient, err := api.NewClient(&api.Config{Address: c.config.VaultAddr})
	if err != nil {
		return fmt.Errorf(errCreateVaultClient, err)
	}

	resp, err := vaultClient.Logical().Write("auth/approle/login", map[string]interface{}{
		"role_id":   roleID,
		"secret_id": secretID,
	})
	if err != nil {
		return fmt.Errorf("vault approle login failed: %w", err)
	}

	if resp == nil || resp.Auth == nil {
		return fmt.Errorf("vault approle login returned empty auth response")
	}

	c.vaultToken = resp.Auth.ClientToken
	return nil
}

func (c *Client) authenticateKubernetes() error {
	jwt, err := readFileContent(c.config.SATokenPath)
	if err != nil {
		return fmt.Errorf("failed to read service account token from %s: %w", c.config.SATokenPath, err)
	}

	vaultClient, err := api.NewClient(&api.Config{Address: c.config.VaultAddr})
	if err != nil {
		return fmt.Errorf(errCreateVaultClient, err)
	}

	loginPath := fmt.Sprintf("%s/login", c.config.K8sMountPath)
	resp, err := vaultClient.Logical().Write(loginPath, map[string]interface{}{
		"role": c.config.K8sRole,
		"jwt":  jwt,
	})
	if err != nil {
		return fmt.Errorf("vault kubernetes login failed: %w", err)
	}

	if resp == nil || resp.Auth == nil {
		return fmt.Errorf("vault kubernetes login returned empty auth response")
	}

	c.vaultToken = resp.Auth.ClientToken
	return nil
}

// ResolveEnvs scans all current environment variables for those prefixed with "_".
// For each one, it strips the prefix to get the secret key name and looks it up
// in the resolved Vault secret path.
//
// The secret path is resolved with the following priority:
//  1. The optional secretPath argument, if provided and non-empty.
//  2. The VAULT_SECRET_PATH environment variable, if set.
//  3. The default path: secret/data/services/<app_name>/config (requires VAULT_APP_NAME).
//
// Returns the number of resolved variables and any error encountered.
func (c *Client) ResolveEnvs(secretPath ...string) (int, error) {
	if c.vaultToken == "" {
		return 0, fmt.Errorf(errNotAuthenticated)
	}

	path := c.resolveSecretPath(secretPath...)
	secrets, err := c.fetchSecrets(path)
	if err != nil {
		return 0, err
	}

	resolved := 0

	for _, kv := range os.Environ() {
		parts := strings.SplitN(kv, "=", 2)
		if len(parts) != 2 {
			continue
		}

		key := parts[0]
		if !strings.HasPrefix(key, envPrefix) {
			continue
		}

		secretKey := strings.TrimPrefix(key, envPrefix)

		if secretKey == "" {
			continue
		}

		value, ok := secrets[secretKey]
		if !ok {
			return resolved, fmt.Errorf("secret key %q not found in vault path %s", secretKey, path)
		}

		strValue, ok := value.(string)
		if !ok {
			return resolved, fmt.Errorf("secret key %q has non-string value in vault", secretKey)
		}

		if err := os.Setenv(secretKey, strValue); err != nil {
			return resolved, fmt.Errorf("failed to set env %s: %w", secretKey, err)
		}

		os.Unsetenv(key)
		resolved++
	}

	return resolved, nil
}

// resolveSecretPath determines the Vault secret path using the following priority:
//  1. The first element of override, if provided and non-empty.
//  2. The VAULT_SECRET_PATH environment variable, if set.
//  3. The default format: secret/data/services/<app_name>/config.
func (c *Client) resolveSecretPath(override ...string) string {
	if len(override) > 0 && override[0] != "" {
		return override[0]
	}
	if envPath := os.Getenv(EnvVaultSecretPath); envPath != "" {
		return envPath
	}
	return fmt.Sprintf(secretPathFmt, c.config.AppName)
}

// fetchSecrets retrieves the secret data from the given Vault path.
func (c *Client) fetchSecrets(path string) (map[string]interface{}, error) {
	vaultClient, err := api.NewClient(&api.Config{Address: c.config.VaultAddr})
	if err != nil {
		return nil, fmt.Errorf(errCreateVaultClient, err)
	}

	vaultClient.SetToken(c.vaultToken)

	secret, err := vaultClient.Logical().Read(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read vault secret at %s: %w", path, err)
	}

	if secret == nil || secret.Data == nil {
		return nil, fmt.Errorf("no secret data found at %s", path)
	}

	data, ok := secret.Data["data"].(map[string]interface{})
	if !ok {
		return secret.Data, nil
	}

	return data, nil
}

// ReadSecret reads all key-value pairs from the given Vault KV v2 secret path.
// The path should be the full KV v2 path (e.g. "secret/data/ci/kubeconfig/home-lab").
// Returns a map of secret keys to their values.
func (c *Client) ReadSecret(path string) (map[string]interface{}, error) {
	if c.vaultToken == "" {
		return nil, fmt.Errorf(errNotAuthenticated)
	}
	return c.fetchSecrets(path)
}

// ReadSecretField reads a specific field from a Vault KV v2 secret.
// The path should be the full KV v2 path (e.g. "secret/data/ci/kubeconfig/home-lab").
func (c *Client) ReadSecretField(path, field string) (string, error) {
	data, err := c.ReadSecret(path)
	if err != nil {
		return "", err
	}

	value, ok := data[field]
	if !ok {
		return "", fmt.Errorf("field %q not found in vault path %s", field, path)
	}

	strValue, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("field %q has non-string value in vault path %s", field, path)
	}

	return strValue, nil
}

// ListSecrets lists the secret keys under the given KV v2 path.
// The path should use the "metadata" prefix for listing (e.g. "secret/metadata/ci/kubeconfig").
// Returns a slice of key names found at that path.
func (c *Client) ListSecrets(path string) ([]string, error) {
	if c.vaultToken == "" {
		return nil, fmt.Errorf(errNotAuthenticated)
	}

	vaultClient, err := api.NewClient(&api.Config{Address: c.config.VaultAddr})
	if err != nil {
		return nil, fmt.Errorf(errCreateVaultClient, err)
	}

	vaultClient.SetToken(c.vaultToken)

	secret, err := vaultClient.Logical().List(path)
	if err != nil {
		return nil, fmt.Errorf("failed to list vault secrets at %s: %w", path, err)
	}

	if secret == nil || secret.Data == nil {
		return nil, fmt.Errorf("no secrets found at %s", path)
	}

	keysRaw, ok := secret.Data["keys"].([]interface{})
	if !ok {
		return nil, fmt.Errorf("unexpected data format at %s", path)
	}

	keys := make([]string, 0, len(keysRaw))
	for _, k := range keysRaw {
		if s, ok := k.(string); ok {
			keys = append(keys, s)
		}
	}

	return keys, nil
}

// WriteSecret writes key-value pairs to the given KV v2 secret path.
// The path should be the full KV v2 data path (e.g. "secret/data/ci/kubeconfig/home-lab").
func (c *Client) WriteSecret(path string, data map[string]interface{}) error {
	if c.vaultToken == "" {
		return fmt.Errorf(errNotAuthenticated)
	}

	vaultClient, err := api.NewClient(&api.Config{Address: c.config.VaultAddr})
	if err != nil {
		return fmt.Errorf(errCreateVaultClient, err)
	}

	vaultClient.SetToken(c.vaultToken)

	_, err = vaultClient.Logical().Write(path, map[string]interface{}{
		"data": data,
	})
	if err != nil {
		return fmt.Errorf("failed to write vault secret at %s: %w", path, err)
	}

	return nil
}

// DeleteSecret deletes a secret at the given KV v2 metadata path.
// The path should use the "metadata" prefix (e.g. "secret/metadata/ci/kubeconfig/home-lab").
func (c *Client) DeleteSecret(path string) error {
	if c.vaultToken == "" {
		return fmt.Errorf(errNotAuthenticated)
	}

	vaultClient, err := api.NewClient(&api.Config{Address: c.config.VaultAddr})
	if err != nil {
		return fmt.Errorf(errCreateVaultClient, err)
	}

	vaultClient.SetToken(c.vaultToken)

	_, err = vaultClient.Logical().Delete(path)
	if err != nil {
		return fmt.Errorf("failed to delete vault secret at %s: %w", path, err)
	}

	return nil
}

// VaultClient returns the underlying authenticated Vault API client.
// This is useful for advanced operations (policies, auth methods, etc.) not covered by helper methods.
func (c *Client) VaultClient() (*api.Client, error) {
	if c.vaultToken == "" {
		return nil, fmt.Errorf(errNotAuthenticated)
	}

	vaultClient, err := api.NewClient(&api.Config{Address: c.config.VaultAddr})
	if err != nil {
		return nil, fmt.Errorf(errCreateVaultClient, err)
	}

	vaultClient.SetToken(c.vaultToken)
	return vaultClient, nil
}

// readFileContent reads and trims the content of a file.
func readFileContent(path string) (string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(content)), nil
}
