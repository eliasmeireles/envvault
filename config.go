package envvault

import (
	"fmt"
	"os"
)

const (
	envPrefix      = "_"
	secretPathFmt  = "secret/data/services/%s/config"
	errRequiredFmt = "environment variable %s is required"

	// EnvVaultAddr is the environment variable for the Vault server address.
	EnvVaultAddr = "VAULT_ADDR"

	// EnvVaultRoleIDFile is the environment variable for the path to the file containing the AppRole role ID.
	EnvVaultRoleIDFile = "VAULT_ROLE_ID_FILE"

	// EnvVaultSecretIDFile is the environment variable for the path to the file containing the AppRole secret ID.
	EnvVaultSecretIDFile = "VAULT_SECRET_ID_FILE"

	// EnvVaultAppName is the environment variable for the application name used to build the Vault secret path.
	EnvVaultAppName = "VAULT_APP_NAME"
)

// Config holds the configuration needed to connect to Vault and retrieve secrets.
type Config struct {
	VaultAddr    string
	RoleIDFile   string
	SecretIDFile string
	AppName      string
}

// ConfigFromEnv creates a Config by reading required environment variables.
func ConfigFromEnv() (Config, error) {
	addr := os.Getenv(EnvVaultAddr)
	if addr == "" {
		return Config{}, fmt.Errorf(errRequiredFmt, EnvVaultAddr)
	}

	roleIDFile := os.Getenv(EnvVaultRoleIDFile)
	if roleIDFile == "" {
		return Config{}, fmt.Errorf(errRequiredFmt, EnvVaultRoleIDFile)
	}

	secretIDFile := os.Getenv(EnvVaultSecretIDFile)
	if secretIDFile == "" {
		return Config{}, fmt.Errorf(errRequiredFmt, EnvVaultSecretIDFile)
	}

	appName := os.Getenv(EnvVaultAppName)
	if appName == "" {
		return Config{}, fmt.Errorf(errRequiredFmt, EnvVaultAppName)
	}

	return Config{
		VaultAddr:    addr,
		RoleIDFile:   roleIDFile,
		SecretIDFile: secretIDFile,
		AppName:      appName,
	}, nil
}
