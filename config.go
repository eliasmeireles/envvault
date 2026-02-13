package envvault

import (
	"fmt"
	"os"
)

// AuthMethod represents the Vault authentication method.
type AuthMethod string

const (
	// AuthMethodAppRole uses Vault AppRole authentication with role_id and secret_id files.
	AuthMethodAppRole AuthMethod = "approle"

	// AuthMethodKubernetes uses Vault Kubernetes authentication with a ServiceAccount JWT token.
	AuthMethodKubernetes AuthMethod = "kubernetes"
)

const (
	envPrefix      = "_"
	secretPathFmt  = "secret/data/services/%s/config"
	errRequiredFmt = "environment variable %s is required"

	defaultSATokenPath  = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultK8sMountPath = "auth/kubernetes"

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

	// EnvVaultK8sRole is the environment variable for the Vault Kubernetes auth role name.
	EnvVaultK8sRole = "VAULT_K8S_ROLE"

	// EnvVaultK8sMountPath is the environment variable for the Vault Kubernetes auth mount path.
	EnvVaultK8sMountPath = "VAULT_K8S_MOUNT_PATH"

	// EnvVaultSATokenPath is the environment variable for the ServiceAccount token file path.
	EnvVaultSATokenPath = "VAULT_SA_TOKEN_PATH"
)

// Config holds the configuration needed to connect to Vault and retrieve secrets.
type Config struct {
	VaultAddr  string
	AppName    string
	AuthMethod AuthMethod

	// AppRole fields
	RoleIDFile   string
	SecretIDFile string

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

	switch method {
	case AuthMethodKubernetes:
		if err := cfg.loadKubernetesConfig(); err != nil {
			return Config{}, err
		}
	case AuthMethodAppRole:
		if err := cfg.loadAppRoleConfig(); err != nil {
			return Config{}, err
		}
	default:
		return Config{}, fmt.Errorf(
			"unable to detect auth method: set %s or %s",
			EnvVaultK8sRole, EnvVaultRoleIDFile,
		)
	}

	return cfg, nil
}

func detectAuthMethod() AuthMethod {
	if explicit := os.Getenv(EnvVaultAuthMethod); explicit != "" {
		return AuthMethod(explicit)
	}
	if os.Getenv(EnvVaultK8sRole) != "" {
		return AuthMethodKubernetes
	}
	if os.Getenv(EnvVaultRoleIDFile) != "" {
		return AuthMethodAppRole
	}
	return ""
}

func (c *Config) loadAppRoleConfig() error {
	c.RoleIDFile = os.Getenv(EnvVaultRoleIDFile)
	if c.RoleIDFile == "" {
		return fmt.Errorf(errRequiredFmt, EnvVaultRoleIDFile)
	}

	c.SecretIDFile = os.Getenv(EnvVaultSecretIDFile)
	if c.SecretIDFile == "" {
		return fmt.Errorf(errRequiredFmt, EnvVaultSecretIDFile)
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
