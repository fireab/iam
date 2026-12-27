package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

// fakeEnv builds getenv and readFile functions from maps.
func fakeEnv(vars map[string]string, files map[string]string) (func(string) string, func(string) ([]byte, error)) {
	getenv := func(k string) string { return vars[k] }
	readFile := func(p string) ([]byte, error) {
		if c, ok := files[p]; ok {
			return []byte(c), nil
		}
		return nil, os.ErrNotExist
	}
	return getenv, readFile
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"IAM_ENV": "dev"}, nil))
	if err != nil {
		t.Fatalf("load with no env: %v", err)
	}
	if cfg.Env != EnvDev || cfg.HTTPAddr != ":8080" || cfg.Issuer != "http://localhost:8080" {
		t.Errorf("unexpected defaults: %+v", cfg)
	}
	if n := cfg.Notify; n.EmailProvider != ProviderNone || n.SMSProvider != ProviderNone || n.PhoneRegion != "ET" {
		t.Errorf("unexpected notification defaults: %+v", n)
	}
	if cfg.Log.Level != "info" || cfg.Log.Format != "json" {
		t.Errorf("unexpected log defaults: %+v", cfg.Log)
	}
	if cfg.DatabaseURL.IsSet() || cfg.RedisURL.IsSet() {
		t.Error("database and redis should be unset by default")
	}
}

func TestLoadReadsFileVariants(t *testing.T) {
	cfg, err := load(fakeEnv(
		map[string]string{"IAM_ENV": "dev", "IAM_DB_URL_FILE": "/run/secrets/iam_db_url", "IAM_REDIS_URL": "redis://r:6379/0"},
		map[string]string{"/run/secrets/iam_db_url": "postgres://iam:s3cret@db/iam\n"},
	))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.DatabaseURL.Reveal(); got != "postgres://iam:s3cret@db/iam" {
		t.Errorf("DatabaseURL = %q, want trailing newline trimmed", got)
	}
	if got := cfg.RedisURL.Reveal(); got != "redis://r:6379/0" {
		t.Errorf("RedisURL = %q", got)
	}
}

func TestLoadErrors(t *testing.T) {
	tests := []struct {
		name    string
		vars    map[string]string
		wantErr string
	}{
		{"env is required", map[string]string{}, "IAM_ENV is required"},
		{"staging needs issuer", map[string]string{"IAM_ENV": "staging"}, "IAM_ISSUER is required in staging"},
		{"issuer with credentials", map[string]string{"IAM_ENV": "dev", "IAM_ISSUER": "https://u:pw@iam.example.com"}, "must not contain user information"},
		{"both value and file", map[string]string{"IAM_DB_URL": "x", "IAM_DB_URL_FILE": "/f"}, "set only one of IAM_DB_URL and IAM_DB_URL_FILE"},
		{"missing secret file", map[string]string{"IAM_DB_URL_FILE": "/missing"}, "read IAM_DB_URL_FILE"},
		{"bad env", map[string]string{"IAM_ENV": "prod"}, "IAM_ENV must be dev, staging or production"},
		{"bad level", map[string]string{"IAM_LOG_LEVEL": "loud"}, "IAM_LOG_LEVEL"},
		{"bad format", map[string]string{"IAM_LOG_FORMAT": "xml"}, "log format must be json or text"},
		{"production needs issuer", map[string]string{"IAM_ENV": "production"}, "IAM_ISSUER is required in production"},
		{"production needs https", map[string]string{"IAM_ENV": "production", "IAM_ISSUER": "http://iam.example.com"}, "must use https in production"},
		{"staging needs https", map[string]string{"IAM_ENV": "staging", "IAM_ISSUER": "http://iam.example.com"}, "must use https in staging"},
		{"issuer with query", map[string]string{"IAM_ENV": "dev", "IAM_ISSUER": "https://iam.example.com/?a=b"}, "must not have a query or fragment"},
		{"relative issuer", map[string]string{"IAM_ENV": "dev", "IAM_ISSUER": "iam.example.com"}, "absolute http(s) URL"},
		{"smtp without URL", map[string]string{"IAM_ENV": "dev", "IAM_EMAIL_PROVIDER": "smtp"}, "IAM_SMTP_URL is required"},
		{"email API without key", map[string]string{"IAM_ENV": "dev", "IAM_EMAIL_PROVIDER": "http"}, "IAM_EMAIL_API_KEY is required"},
		{"sms API without URL", map[string]string{"IAM_ENV": "dev", "IAM_SMS_PROVIDER": "http"}, "IAM_SMS_API_URL is required"},
		{"unknown sms provider", map[string]string{"IAM_ENV": "dev", "IAM_SMS_PROVIDER": "pigeon"}, "IAM_SMS_PROVIDER must be"},
		{"sms sink outside dev", map[string]string{"IAM_ENV": "staging", "IAM_ISSUER": "https://iam.example.com", "IAM_SMS_PROVIDER": "sink",
			"IAM_EMAIL_PROVIDER": "smtp", "IAM_SMTP_URL": "smtp://m:25", "IAM_EMAIL_FROM": "a@b.c"}, "sink is for dev only"},
		{"production text logs", map[string]string{"IAM_ENV": "production", "IAM_ISSUER": "https://iam.example.com", "IAM_LOG_FORMAT": "text"}, "must be json in production"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := load(fakeEnv(tt.vars, nil))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

func TestCredentialsInIssuerAreNotEchoed(t *testing.T) {
	_, err := load(fakeEnv(map[string]string{"IAM_ENV": "dev", "IAM_ISSUER": "https://u:pw-leak@iam.example.com"}, nil))
	if err == nil || strings.Contains(err.Error(), "pw-leak") {
		t.Fatalf("err = %v, want an error that does not contain the password", err)
	}
}

func TestLoadReportsAllProblems(t *testing.T) {
	_, err := load(fakeEnv(map[string]string{"IAM_ENV": "nope", "IAM_LOG_LEVEL": "loud"}, nil))
	if err == nil {
		t.Fatal("want error")
	}
	for _, want := range []string{"IAM_ENV", "IAM_LOG_LEVEL"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %s", err, want)
		}
	}
}

func TestLoadProductionValid(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{"IAM_ENV": "production", "IAM_ISSUER": "https://iam.example.com"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Env != EnvProduction {
		t.Errorf("Env = %q", cfg.Env)
	}
}

func TestSecretNeverPrints(t *testing.T) {
	s := Secret("postgres://iam:s3cret@db/iam")
	cfg := Config{DatabaseURL: s}
	b, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	outputs := []string{
		fmt.Sprint(s), fmt.Sprintf("%s %v %+v %#v %q", s, s, s, s, s),
		fmt.Sprintf("%v %+v", cfg, cfg), string(b), s.LogValue().String(),
		errors.New("connect " + s.String()).Error(),
	}
	for _, out := range outputs {
		if strings.Contains(out, "s3cret") {
			t.Errorf("secret leaked in %q", out)
		}
	}
	if s.Reveal() != "postgres://iam:s3cret@db/iam" {
		t.Error("Reveal must return the plain value")
	}
}

func TestPasswordSettings(t *testing.T) {
	dev, err := load(fakeEnv(map[string]string{"IAM_ENV": "dev"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	want := Passwords{Argon2MemoryKiB: 65536, Argon2Time: 3, Argon2Workers: 4, Argon2Queue: 256, BreachCheck: BreachCheckLocal}
	if dev.Passwords != want {
		t.Errorf("dev defaults = %+v, want %+v", dev.Passwords, want)
	}
	prod, err := load(fakeEnv(map[string]string{"IAM_ENV": "production", "IAM_ISSUER": "https://iam.example.com", "IAM_MIGRATE_DB_URL": "postgres://x"}, nil))
	if err != nil {
		t.Fatal(err)
	}
	if prod.Passwords.BreachCheck != BreachCheckHIBP {
		t.Errorf("production breach check = %q, want hibp", prod.Passwords.BreachCheck)
	}
	set, err := load(fakeEnv(map[string]string{"IAM_ENV": "dev", "IAM_ARGON2_MEMORY_KIB": "131072", "IAM_ARGON2_WORKERS": "8", "IAM_BREACH_CHECK": "HIBP"}, nil))
	if err != nil || set.Passwords.Argon2MemoryKiB != 131072 || set.Passwords.Argon2Workers != 8 || set.Passwords.BreachCheck != BreachCheckHIBP {
		t.Errorf("explicit settings = %+v, %v", set.Passwords, err)
	}
	for name, v := range map[string]string{
		"IAM_ARGON2_MEMORY_KIB": "1024", // below 8 MiB
		"IAM_ARGON2_TIME":       "0",
		"IAM_ARGON2_WORKERS":    "many",
		"IAM_BREACH_CHECK":      "off",
	} {
		if _, err := load(fakeEnv(map[string]string{"IAM_ENV": "dev", name: v}, nil)); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s=%q: %v", name, v, err)
		}
	}
}
