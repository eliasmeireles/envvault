# envvault

A Go library that resolves environment variables prefixed with `_` by fetching their values from HashiCorp Vault using
AppRole authentication.

## How It Works

1. Environment variables prefixed with `_` are treated as Vault-managed secrets
2. The library authenticates to Vault using AppRole (role_id + secret_id from files)
3. It reads all secrets from `secret/data/services/<VAULT_APP_NAME>/config`
4. For each `_VARIABLE_NAME` env var, it looks up `VARIABLE_NAME` as a key in the Vault secret and sets it as a regular
   env var

## Configuration

The library reads its configuration from environment variables:

| Variable               | Description                                     | Example                   |
|------------------------|-------------------------------------------------|---------------------------|
| `VAULT_ADDR`           | Vault server address                            | `http://vault:8200`       |
| `VAULT_ROLE_ID_FILE`   | Path to file containing AppRole role_id         | `/vault/custom/role_id`   |
| `VAULT_SECRET_ID_FILE` | Path to file containing AppRole secret_id       | `/vault/custom/secret_id` |
| `VAULT_APP_NAME`       | Application name (used to build the Vault path) | `mailer-app`              |

The Vault secret path is automatically built as: `secret/data/services/<VAULT_APP_NAME>/config`

## Usage

```go
package main

import (
	"log"

	"github.com/eliasmeireles/envvault"
)

func main() {
	// Set prefixed env vars (typically done in K8s deployment)
	// os.Setenv("_MY_SECOND_VAULT_SECRET", "")

	client, err := envvault.NewClientFromEnv()
	if err != nil {
		log.Fatalf("failed to create envvault client: %v", err)
	}

	if err := client.Authenticate(); err != nil {
		log.Fatalf("failed to authenticate with vault: %v", err)
	}

	resolved, err := client.ResolveEnvs()
	if err != nil {
		log.Fatalf("failed to resolve env vars: %v", err)
	}

	log.Printf("resolved %d environment variables from vault", resolved)

	// Now os.Getenv("MY_SECOND_VAULT_SECRET") returns the value from Vault
}
```

## Kubernetes Deployment Example

```yaml
env:
  # Vault-managed secrets (resolved by envvault)
  - name: _MY_FIRST_VAULT_SECRET
    value: ""
  - name: _MY_SECOND_VAULT_SECRET
    value: ""

  # Vault config
  - name: VAULT_ADDR
    value: "http://vault:8200"
  - name: VAULT_ROLE_ID_FILE
    value: "/vault/custom/role_id"
  - name: VAULT_SECRET_ID_FILE
    value: "/vault/custom/secret_id"
  - name: VAULT_APP_NAME
    value: "my-app"
```
