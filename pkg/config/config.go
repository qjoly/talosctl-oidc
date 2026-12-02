// Package config provides configuration loading for the talosctl-oidc server.
//
// Configuration is loaded from two sources, with environment variables taking
// precedence over values defined in a YAML configuration file:
//
//  1. YAML configuration file (base values)
//  2. Environment variables (override file values)
//
// The config file path is resolved in order:
//   - --config flag on the serve command
//   - TALOSCTL_OIDC_CONFIG environment variable
//
// When no config file is specified, all values come from environment variables
// (backwards-compatible with the original behavior).
package config

import (
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// RBACRule represents a single RBAC mapping rule.
// It maps a specific claim value to a set of Talos roles.
type RBACRule struct {
	Claim string   `yaml:"claim"` // The OIDC claim to check (e.g., "groups", "roles")
	Value string   `yaml:"value"` // The expected claim value (e.g., "platform-admins")
	Roles []string `yaml:"roles"` // The Talos roles to assign when this rule matches
}

// RBACConfig holds the RBAC configuration with mapping rules.
type RBACConfig struct {
	Rules []RBACRule `yaml:"rules"` // List of RBAC mapping rules
}

// FileConfig represents the YAML configuration file structure.
// All fields are optional; missing fields are left at their zero value and
// can be filled in by environment variables.
type FileConfig struct {
	// Certificate issuing configuration.
	//
	// Certificates are issued by delegating to the Talos API
	// (GenerateClientConfiguration) using a client credential, so the CA private
	// key is never given to this server. TalosConfig is the path to that
	// credential; leave it empty in-cluster to use the credential provisioned by
	// the talos.dev ServiceAccount.
	TalosConfig string `yaml:"talos_config"` // Path to talosconfig (Talos API client credential).

	// OIDC configuration.
	IssuerURL        string `yaml:"issuer_url"`         // OIDC issuer URL for token validation.
	ClientID         string `yaml:"client_id"`          // Expected OIDC client ID / audience.
	ClientSecret     string `yaml:"client_secret"`      // OIDC client secret (for HS256-signed tokens).
	ClientSecretFile string `yaml:"client_secret_file"` // Path to file containing OIDC client secret.

	// Server configuration.
	Listen    string   `yaml:"listen"`    // Address to listen on (default: ":8443").
	Endpoints []string `yaml:"endpoints"` // Talos node endpoints.
	CertTTL   string   `yaml:"cert_ttl"`  // Certificate lifetime (e.g. "1h").
	Roles     []string `yaml:"roles"`     // Talos roles (default: ["os:admin"]).

	// TLS configuration.
	TLSCert  string `yaml:"tls_cert"` // Path to TLS certificate file.
	TLSKey   string `yaml:"tls_key"`  // Path to TLS private key file.
	Insecure bool   `yaml:"insecure"` // Serve plain HTTP (no TLS).
	DataDir  string `yaml:"data_dir"` // Directory to persist self-signed TLS certificate.

	// Audit & admin configuration.
	AuditLog   string `yaml:"audit_log"`   // Path to audit log file.
	CertLog    string `yaml:"cert_log"`    // Path to persistent certificate issuance log (empty = disabled).
	AdminToken string `yaml:"admin_token"` // Bearer token for /admin/* endpoints.

	// Rate limiting configuration.
	RateLimitRequests int           `yaml:"rate_limit_requests"` // Requests per window (default: 0 = disabled).
	RateLimitWindow   time.Duration `yaml:"rate_limit_window"`   // Rate limit window (default: 1m).

	// IP allowlist configuration.
	IPAllowlist []string `yaml:"ip_allowlist"` // List of allowed CIDRs/IPs (empty = allow all).

	// Trusted reverse proxies. X-Forwarded-For is only honored when the direct
	// peer is in this list; otherwise the header is attacker-controlled and
	// ignored. Empty (default) = never trust X-Forwarded-For.
	TrustedProxies []string `yaml:"trusted_proxies"`

	// RBAC configuration.
	RBAC RBACConfig `yaml:"rbac"` // RBAC rules for dynamic role mapping based on OIDC claims.
}

// ResolvedConfig holds the final merged configuration values as strings,
// ready for validation and conversion in the serve command.
type ResolvedConfig struct {
	TalosConfig       string
	IssuerURL         string
	ClientID          string
	ClientSecret      string
	ClientSecretFile  string
	Listen            string
	Endpoints         []string
	CertTTL           string
	Roles             []string
	TLSCert           string
	TLSKey            string
	Insecure          bool
	DataDir           string
	AuditLog          string
	CertLog           string
	AdminToken        string
	RateLimitRequests int
	RateLimitWindow   time.Duration
	IPAllowlist       []string
	TrustedProxies    []string
	RBAC              RBACConfig // RBAC rules for dynamic role mapping
}

// LoadFile reads and parses a YAML configuration file.
// Returns an empty FileConfig (no error) if path is empty.
func LoadFile(path string) (*FileConfig, error) {
	if path == "" {
		return &FileConfig{}, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config file %s: %w", path, err)
	}

	var cfg FileConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config file %s: %w", path, err)
	}

	return &cfg, nil
}

// Load resolves the full configuration by merging the config file with
// environment variables. Env vars always take precedence over file values.
//
// configPath is the path to the YAML config file. If empty, the
// TALOSCTL_OIDC_CONFIG env var is checked as a fallback.
func Load(configPath string) (*ResolvedConfig, error) {
	// Resolve config file path: flag > env var.
	if configPath == "" {
		configPath = os.Getenv("TALOSCTL_OIDC_CONFIG")
	}

	fileCfg, err := LoadFile(configPath)
	if err != nil {
		return nil, err
	}

	rc := &ResolvedConfig{}

	// Start with file values, then override with env vars.
	rc.TalosConfig = envOrDefault("TALOSCTL_OIDC_TALOS_CONFIG", fileCfg.TalosConfig)
	rc.IssuerURL = envOrDefault("TALOSCTL_OIDC_ISSUER_URL", fileCfg.IssuerURL)
	rc.ClientID = envOrDefault("TALOSCTL_OIDC_CLIENT_ID", fileCfg.ClientID)
	rc.ClientSecret = envOrDefault("TALOSCTL_OIDC_CLIENT_SECRET", fileCfg.ClientSecret)
	rc.ClientSecretFile = envOrDefault("TALOSCTL_OIDC_CLIENT_SECRET_FILE", fileCfg.ClientSecretFile)
	rc.Listen = envOrDefault("TALOSCTL_OIDC_LISTEN", fileCfg.Listen)
	rc.CertTTL = envOrDefault("TALOSCTL_OIDC_CERT_TTL", fileCfg.CertTTL)
	rc.TLSCert = envOrDefault("TALOSCTL_OIDC_TLS_CERT", fileCfg.TLSCert)
	rc.TLSKey = envOrDefault("TALOSCTL_OIDC_TLS_KEY", fileCfg.TLSKey)
	rc.DataDir = envOrDefault("TALOSCTL_OIDC_DATA_DIR", fileCfg.DataDir)
	rc.AuditLog = envOrDefault("TALOSCTL_OIDC_AUDIT_LOG", fileCfg.AuditLog)
	rc.CertLog = envOrDefault("TALOSCTL_OIDC_CERT_LOG", fileCfg.CertLog)
	rc.AdminToken = envOrDefault("TALOSCTL_OIDC_ADMIN_TOKEN", fileCfg.AdminToken)

	// Endpoints: env var (comma-separated) > file (list).
	if envEndpoints := os.Getenv("TALOSCTL_OIDC_ENDPOINTS"); envEndpoints != "" {
		rc.Endpoints = splitCSV(envEndpoints)
	} else if len(fileCfg.Endpoints) > 0 {
		rc.Endpoints = fileCfg.Endpoints
	}

	// Roles: env var (comma-separated) > file (list).
	if envRoles := os.Getenv("TALOSCTL_OIDC_ROLES"); envRoles != "" {
		rc.Roles = splitCSV(envRoles)
	} else if len(fileCfg.Roles) > 0 {
		rc.Roles = fileCfg.Roles
	}

	// Insecure: env var > file.
	if envInsecure := os.Getenv("TALOSCTL_OIDC_INSECURE"); envInsecure != "" {
		rc.Insecure = strings.EqualFold(envInsecure, "true") || envInsecure == "1"
	} else {
		rc.Insecure = fileCfg.Insecure
	}

	// Rate limiting: env var > file.
	rc.RateLimitRequests = fileCfg.RateLimitRequests
	if envRateLimit := os.Getenv("TALOSCTL_OIDC_RATE_LIMIT_REQUESTS"); envRateLimit != "" {
		// Best effort: a malformed value keeps the file-configured default.
		_, _ = fmt.Sscanf(envRateLimit, "%d", &rc.RateLimitRequests)
	}

	rc.RateLimitWindow = fileCfg.RateLimitWindow
	if envWindow := os.Getenv("TALOSCTL_OIDC_RATE_LIMIT_WINDOW"); envWindow != "" {
		if d, err := time.ParseDuration(envWindow); err == nil {
			rc.RateLimitWindow = d
		}
	}

	// IP allowlist: env var (comma-separated) > file.
	if envAllowlist := os.Getenv("TALOSCTL_OIDC_IP_ALLOWLIST"); envAllowlist != "" {
		rc.IPAllowlist = splitCSV(envAllowlist)
	} else if len(fileCfg.IPAllowlist) > 0 {
		rc.IPAllowlist = fileCfg.IPAllowlist
	}

	// Trusted proxies: env var (comma-separated) > file.
	if envTrusted := os.Getenv("TALOSCTL_OIDC_TRUSTED_PROXIES"); envTrusted != "" {
		rc.TrustedProxies = splitCSV(envTrusted)
	} else if len(fileCfg.TrustedProxies) > 0 {
		rc.TrustedProxies = fileCfg.TrustedProxies
	}

	// RBAC: file config takes precedence for rules; env var can override the entire RBAC config.
	// If TALOSCTL_OIDC_RBAC_CONFIG is set, it should point to a separate RBAC config file.
	rc.RBAC = fileCfg.RBAC

	return rc, nil
}

// Validate checks that all required fields are present and returns a
// descriptive error listing any missing configuration.
func (rc *ResolvedConfig) Validate() error {
	var missing []string
	// The server signs nothing locally: it delegates to the Talos API using a
	// client credential (talos_config, or the in-cluster ServiceAccount), so no
	// CA material is required.
	if rc.IssuerURL == "" {
		missing = append(missing, "issuer_url / TALOSCTL_OIDC_ISSUER_URL")
	}
	if rc.ClientID == "" {
		missing = append(missing, "client_id / TALOSCTL_OIDC_CLIENT_ID")
	}
	if len(rc.Endpoints) == 0 {
		missing = append(missing, "endpoints / TALOSCTL_OIDC_ENDPOINTS")
	}
	if len(missing) > 0 {
		return fmt.Errorf("required configuration not set: %s", strings.Join(missing, ", "))
	}

	// Validate TLS configuration.
	if (rc.TLSCert != "") != (rc.TLSKey != "") {
		return fmt.Errorf("tls_cert and tls_key must both be set (or both unset)")
	}
	if rc.TLSCert != "" && rc.Insecure {
		return fmt.Errorf("cannot set both tls_cert and insecure=true")
	}

	return nil
}

// ApplyDefaults fills in default values for optional fields that are empty.
func (rc *ResolvedConfig) ApplyDefaults() {
	if rc.Listen == "" {
		rc.Listen = ":8443"
	}
	// Only apply default roles if:
	// 1. No roles are configured, AND
	// 2. RBAC is not enabled (no rules configured)
	// This allows users to set roles: [] with RBAC to enforce least privilege.
	if len(rc.Roles) == 0 && len(rc.RBAC.Rules) == 0 {
		rc.Roles = []string{"os:admin"}
	}
}

// LoadClientSecret reads the OIDC client secret from a file if configured.
// This avoids exposing the secret in process arguments (visible via ps aux).
func (rc *ResolvedConfig) LoadClientSecret() error {
	if rc.ClientSecretFile == "" {
		return nil
	}
	data, err := os.ReadFile(rc.ClientSecretFile)
	if err != nil {
		return fmt.Errorf("reading client secret file %s: %w", rc.ClientSecretFile, err)
	}
	rc.ClientSecret = strings.TrimSpace(string(data))
	return nil
}

// ParseCertTTL parses the CertTTL string into a time.Duration.
// Returns 5m if empty. A short default TTL limits exposure from compromised
// certificates (ISO 27001 A.9.2.6 compensating control — see SEC-3).
func (rc *ResolvedConfig) ParseCertTTL() (time.Duration, error) {
	if rc.CertTTL == "" {
		return 5 * time.Minute, nil
	}
	d, err := time.ParseDuration(rc.CertTTL)
	if err != nil {
		return 0, fmt.Errorf("invalid cert_ttl %q: %w", rc.CertTTL, err)
	}
	return d, nil
}

// envOrDefault returns the environment variable value if set, otherwise the
// provided fallback.
func envOrDefault(envKey, fallback string) string {
	if v := os.Getenv(envKey); v != "" {
		return v
	}
	return fallback
}

// splitCSV splits a comma-separated env value, trimming spaces and dropping
// empty entries so "a, ,b," yields ["a", "b"].
func splitCSV(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
