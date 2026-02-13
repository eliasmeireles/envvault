package envvault

import (
	"fmt"
	"os"
	"strings"

	"github.com/hashicorp/vault/api"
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
	case AuthMethodKubernetes:
		return c.authenticateKubernetes()
	case AuthMethodAppRole:
		return c.authenticateAppRole()
	default:
		return fmt.Errorf("unsupported auth method: %s", c.config.AuthMethod)
	}
}

func (c *Client) authenticateAppRole() error {
	roleID, err := readFileContent(c.config.RoleIDFile)
	if err != nil {
		return fmt.Errorf("failed to read role_id from %s: %w", c.config.RoleIDFile, err)
	}

	secretID, err := readFileContent(c.config.SecretIDFile)
	if err != nil {
		return fmt.Errorf("failed to read secret_id from %s: %w", c.config.SecretIDFile, err)
	}

	vaultClient, err := api.NewClient(&api.Config{Address: c.config.VaultAddr})
	if err != nil {
		return fmt.Errorf("failed to create vault client: %w", err)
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
		return fmt.Errorf("failed to create vault client: %w", err)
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
// in the Vault path secret/data/services/<app_name>/config.
// Returns the number of resolved variables and any error encountered.
func (c *Client) ResolveEnvs() (int, error) {
	if c.vaultToken == "" {
		return 0, fmt.Errorf("not authenticated, call Authenticate() first")
	}

	path := fmt.Sprintf(secretPathFmt, c.config.AppName)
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

// fetchSecrets retrieves the secret data from the given Vault path.
func (c *Client) fetchSecrets(path string) (map[string]interface{}, error) {
	vaultClient, err := api.NewClient(&api.Config{Address: c.config.VaultAddr})
	if err != nil {
		return nil, fmt.Errorf("failed to create vault client: %w", err)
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

// readFileContent reads and trims the content of a file.
func readFileContent(path string) (string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(content)), nil
}
