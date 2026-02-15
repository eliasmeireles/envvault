package vault

// SecretReadWriter abstracts Vault KV v2 secret read/write operations.
type SecretReadWriter interface {
	ReadSecret(path string) (map[string]interface{}, error)
	WriteSecret(path string, data map[string]interface{}) error
}

// PolicyManager abstracts Vault policy CRUD operations.
type PolicyManager interface {
	ListPolicies() ([]string, error)
	GetPolicy(name string) (string, error)
	PutPolicy(name, rules string) error
	DeletePolicy(name string) error
}

// AuthManager abstracts Vault auth method operations.
type AuthManager interface {
	EnableAuth(path, authType, description string) error
	DisableAuth(path string) error
	ListAuth() (map[string]AuthMount, error)
}

// EngineManager abstracts Vault secrets engine operations.
type EngineManager interface {
	MountEngine(path, engineType, description string, options map[string]string) error
	UnmountEngine(path string) error
	ListEngines() (map[string]EngineMount, error)
}

// LogicalWriter abstracts Vault logical read/write/delete operations (for roles, etc.).
type LogicalWriter interface {
	Write(path string, data map[string]interface{}) error
	Read(path string) (map[string]interface{}, error)
	Delete(path string) error
	List(path string) ([]interface{}, error)
}
