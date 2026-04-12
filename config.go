package envvault

import (
	"fmt"
	"os"
	"path/filepath"
)

// AuthMethod represents the Vault authentication method.
type AuthMethod string

const (
	// AuthMethodAppRole uses Vault AppRole authentication with role_id and secret_id (inline or from files).
	AuthMethodAppRole AuthMethod = "approle"

	// AuthMethodKubernetes uses Vault Kubernetes authentication with a ServiceAccount JWT token.
	AuthMethodKubernetes AuthMethod = "kubernetes"

	// AuthMethodToken uses a pre-existing Vault token directly (no login required).
	AuthMethodToken AuthMethod = "token"
)

const (
	envPrefix      = "_"
	secretPathFmt  = "secret/data/services/%s/config"
	errRequiredFmt = "environment variable %s is required"

	defaultSATokenPath  = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultK8sMountPath = "auth/kubernetes"
	defaultVaultTokenFile = ".vault-token"

	// EnvVaultAddr is the environment variable for the Vault server address.
	EnvVaultAddr = "VAULT_ADDR"

	// EnvVaultAppName is the environment variable for the application name used to build the Vault secret path.
	EnvVaultAppName = "VAULT_APP_NAME"

	// EnvVaultAuthMethod is the environment variable to explicitly set the auth method (approle or kubernetes).
	EnvVaultAuthMethod = "VAULT_AUTH_METHOD"

	// EnvVaultRoleIDFile is the environment variable for the path to the file containing the AppRole role ID.
	EnvVaultRoleIDFile = "VAULT_ROLE_ID_FILE"

	// EnvVaultSecretIDFile is the environment variable for the path to the file containing the AppRole secret ID.
	EnvVaultSecretIDFile = "VAULT_SECRET_ID_FILE"

	// EnvVaultRoleID is the environment variable for the AppRole role ID value (inline, no file).
	EnvVaultRoleID = "VAULT_ROLE_ID"

	// EnvVaultSecretID is the environment variable for the AppRole secret ID value (inline, no file).
	EnvVaultSecretID = "VAULT_SECRET_ID"

	// EnvVaultK8sRole is the environment variable for the Vault Kubernetes auth role name.
	EnvVaultK8sRole = "VAULT_K8S_ROLE"

	// EnvVaultK8sMountPath is the environment variable for the Vault Kubernetes auth mount path.
	EnvVaultK8sMountPath = "VAULT_K8S_MOUNT_PATH"

	// EnvVaultSATokenPath is the environment variable for the ServiceAccount token file path.
	EnvVaultSATokenPath = "VAULT_SA_TOKEN_PATH"

	// EnvVaultToken is the environment variable for a direct Vault token.
	EnvVaultToken = "VAULT_TOKEN"

	// EnvVaultSecretPath is the environment variable for a custom Vault secret path,
	// overriding the default path built from VAULT_APP_NAME.
	EnvVaultSecretPath = "VAULT_SECRET_PATH"
)

// HomeVaultTokenPath returns the path to $HOME/.vault-token, or empty if HOME is not set.
func HomeVaultTokenPath() string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, defaultVaultTokenFile)
}

// Config holds the configuration needed to connect to Vault and retrieve secrets.
type Config struct {
	VaultAddr  string
	AppName    string
	AuthMethod AuthMethod

	// AppRole fields (file-based)
	RoleIDFile   string
	SecretIDFile string

	// AppRole fields (inline values — take precedence over files)
	RoleID   string
	SecretID string

	// Kubernetes fields
	K8sRole      string
	K8sMountPath string
	SATokenPath  string
}

// ConfigFromEnv creates a Config by reading environment variables.
// It auto-detects the auth method based on which env vars are set:
//   - If VAULT_AUTH_METHOD is set, it uses that explicitly.
//   - If VAULT_K8S_ROLE is set, it uses Kubernetes auth.
//   - If VAULT_ROLE_ID_FILE is set, it uses AppRole auth.
func ConfigFromEnv() (Config, error) {
	addr := os.Getenv(EnvVaultAddr)
	if addr == "" {
		return Config{}, fmt.Errorf(errRequiredFmt, EnvVaultAddr)
	}

	appName := os.Getenv(EnvVaultAppName)
	if appName == "" {
		return Config{}, fmt.Errorf(errRequiredFmt, EnvVaultAppName)
	}

	method := detectAuthMethod()

	cfg := Config{
		VaultAddr:  addr,
		AppName:    appName,
		AuthMethod: method,
	}

	if err := cfg.loadAuthConfig(method); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// ConfigFromEnvForReadOnly creates a Config by reading environment variables without requiring VAULT_APP_NAME.
// This is useful when you only need to read secrets from a custom path using ReadSecret/ReadSecretField,
// and don't need the ResolveEnvs functionality which depends on VAULT_APP_NAME.
func ConfigFromEnvForReadOnly() (Config, error) {
	addr := os.Getenv(EnvVaultAddr)
	if addr == "" {
		return Config{}, fmt.Errorf(errRequiredFmt, EnvVaultAddr)
	}

	method := detectAuthMethod()

	cfg := Config{
		VaultAddr:  addr,
		AppName:    os.Getenv(EnvVaultAppName),
		AuthMethod: method,
	}

	if err := cfg.loadAuthConfig(method); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

func (c *Config) loadAuthConfig(method AuthMethod) error {
	switch method {
	case AuthMethodToken:
		// No additional config needed; token is read from env at auth time
		return nil
	case AuthMethodKubernetes:
		return c.loadKubernetesConfig()
	case AuthMethodAppRole:
		return c.loadAppRoleConfig()
	default:
		return fmt.Errorf(
			"unable to detect auth method: set %s, %s, or %s",
			EnvVaultToken, EnvVaultK8sRole, EnvVaultRoleIDFile,
		)
	}
}

func detectAuthMethod() AuthMethod {
	if explicit := os.Getenv(EnvVaultAuthMethod); explicit != "" {
		return AuthMethod(explicit)
	}
	if os.Getenv(EnvVaultToken) != "" {
		return AuthMethodToken
	}
	if os.Getenv(EnvVaultK8sRole) != "" {
		return AuthMethodKubernetes
	}
	if os.Getenv(EnvVaultRoleIDFile) != "" || os.Getenv(EnvVaultRoleID) != "" {
		return AuthMethodAppRole
	}
	// Fallback: check $HOME/.vault-token file
	if homeTokenPath := HomeVaultTokenPath(); homeTokenPath != "" {
		if _, err := os.Stat(homeTokenPath); err == nil {
			return AuthMethodToken
		}
	}
	return ""
}

func (c *Config) loadAppRoleConfig() error {
	// Inline values take precedence over file paths
	c.RoleID = os.Getenv(EnvVaultRoleID)
	c.SecretID = os.Getenv(EnvVaultSecretID)

	if c.RoleID != "" && c.SecretID != "" {
		return nil
	}

	// Fall back to file-based config
	c.RoleIDFile = os.Getenv(EnvVaultRoleIDFile)
	c.SecretIDFile = os.Getenv(EnvVaultSecretIDFile)

	if c.RoleID == "" && c.RoleIDFile == "" {
		return fmt.Errorf("one of %s or %s is required", EnvVaultRoleID, EnvVaultRoleIDFile)
	}

	if c.SecretID == "" && c.SecretIDFile == "" {
		return fmt.Errorf("one of %s or %s is required", EnvVaultSecretID, EnvVaultSecretIDFile)
	}

	return nil
}

func (c *Config) loadKubernetesConfig() error {
	c.K8sRole = os.Getenv(EnvVaultK8sRole)
	if c.K8sRole == "" {
		return fmt.Errorf(errRequiredFmt, EnvVaultK8sRole)
	}

	c.K8sMountPath = os.Getenv(EnvVaultK8sMountPath)
	if c.K8sMountPath == "" {
		c.K8sMountPath = defaultK8sMountPath
	}

	c.SATokenPath = os.Getenv(EnvVaultSATokenPath)
	if c.SATokenPath == "" {
		c.SATokenPath = defaultSATokenPath
	}

	return nil
}
