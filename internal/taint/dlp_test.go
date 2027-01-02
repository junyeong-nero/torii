package taint

import (
	"strings"
	"testing"
)

func TestRedactSecretsEscapedBoundariesAndNewRules(t *testing.T) {
	jwt := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

	cases := []struct {
		name        string
		input       string
		wantFinding string
		mustNotHave string
		mustHave    string
	}{
		{
			name:        "literal_backslash_n_akia",
			input:       `prefix\nAKIAIOSFODNN7EXAMPLE\nsuffix`,
			wantFinding: "AWS_ACCESS_KEY",
			mustNotHave: "AKIAIOSFODNN7EXAMPLE",
			mustHave:    `\n[TORII_REDACTED:AWS_ACCESS_KEY]\n`,
		},
		{
			name:        "literal_backslash_n_ghp",
			input:       `line1\nghp_1234567890abcdef1234567890abcdef1234`,
			wantFinding: "GITHUB_TOKEN",
			mustNotHave: "ghp_123456",
			mustHave:    `\n[TORII_REDACTED:GITHUB_TOKEN]`,
		},
		{
			name:        "literal_backslash_n_anthropic",
			input:       `key\nsk-ant-api03-1234567890abcdefghij1234567890`,
			wantFinding: "ANTHROPIC_KEY",
			mustNotHave: "sk-ant-api03",
			mustHave:    `\n[TORII_REDACTED:ANTHROPIC_KEY]`,
		},
		{
			name:        "aws_sts_asia",
			input:       `AWS_ACCESS_KEY_ID=ASIAIOSFODNN7EXAMPLE`,
			wantFinding: "AWS_STS_KEY",
			mustNotHave: "ASIAIOSFODNN7EXAMPLE",
			mustHave:    "[TORII_REDACTED:AWS_STS_KEY]",
		},
		{
			name:        "aws_secret_access_key",
			input:       `AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`,
			wantFinding: "AWS_SECRET",
			mustNotHave: "wJalrXUtnFEMI",
			mustHave:    "[TORII_REDACTED:AWS_SECRET]",
		},
		{
			name:        "aws_session_token",
			input:       `AWS_SESSION_TOKEN=FwoGZXIvYXdzEBYaDExampleSessionToken123456`,
			wantFinding: "AWS_SECRET",
			mustNotHave: "FwoGZXIvYXdz",
			mustHave:    "[TORII_REDACTED:AWS_SECRET]",
		},
		{
			name:        "jwt_token",
			input:       `token=` + jwt,
			wantFinding: "JWT_TOKEN",
			mustNotHave: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
			mustHave:    "[TORII_REDACTED:JWT_TOKEN]",
		},
		{
			name:        "auth_header_bearer",
			input:       `Authorization: Bearer opaque_secret_token_987654321`,
			wantFinding: "AUTH_HEADER",
			mustNotHave: "opaque_secret_token_987654321",
			mustHave:    "Authorization: Bearer [TORII_REDACTED:AUTH_HEADER]",
		},
		{
			name:        "auth_header_basic",
			input:       `Authorization: Basic dXNlcjpzdXBlcnNlY3JldHBhc3N3b3Jk`,
			wantFinding: "AUTH_HEADER",
			mustNotHave: "dXNlcjpzdXBlcnNlY3JldHBhc3N3b3Jk",
			mustHave:    "Authorization: Basic [TORII_REDACTED:AUTH_HEADER]",
		},
		{
			name:        "db_uri_postgres",
			input:       `DATABASE_URL=postgres://admin:S3cr3tPassw0rd@db.internal:5432/prod`,
			wantFinding: "DB_CREDENTIAL",
			mustNotHave: "S3cr3tPassw0rd",
			mustHave:    "postgres://admin:[TORII_REDACTED:DB_CREDENTIAL]@db.internal:5432/prod",
		},
		{
			name:        "db_uri_mongodb_srv",
			input:       `mongodb+srv://app:MyMongoPass123@cluster.example.net/db`,
			wantFinding: "DB_CREDENTIAL",
			mustNotHave: "MyMongoPass123",
			mustHave:    "mongodb+srv://app:[TORII_REDACTED:DB_CREDENTIAL]@cluster.example.net/db",
		},
		{
			name:        "db_uri_redis",
			input:       `rediss://default:RedisAuthSecret99@cache.internal:6379`,
			wantFinding: "DB_CREDENTIAL",
			mustNotHave: "RedisAuthSecret99",
			mustHave:    "[TORII_REDACTED:DB_CREDENTIAL]",
		},
		{
			name:        "env_secret_assignment",
			input:       `SERVICE_API_KEY=live_prod_secret_9876543210`,
			wantFinding: "ENV_SECRET",
			mustNotHave: "live_prod_secret_9876543210",
			mustHave:    "SERVICE_API_KEY=[TORII_REDACTED:ENV_SECRET]",
		},
		{
			name:        "pgp_private_key",
			input:       "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\n\nlQOYBGP1234567890ABCDEFGHIJKLMNOP\n-----END PGP PRIVATE KEY BLOCK-----",
			wantFinding: "PGP_PRIVATE_KEY",
			mustNotHave: "lQOYBGP1234567890",
			mustHave:    "[TORII_REDACTED:PGP_PRIVATE_KEY]",
		},
		{
			name:        "truncated_pem_private_key",
			input:       "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAAB\nAAAAMwAAAAtzc2gtZWQyNTUxOQAAACB1234567890",
			wantFinding: "PRIVATE_KEY",
			mustNotHave: "b3BlbnNzaC1rZXktdjE",
			mustHave:    "[TORII_REDACTED:PRIVATE_KEY]",
		},
		{
			name:        "stripe_rk_live",
			input:       "STRIPE=" + "rk_live_" + "1234567890abcdef123456",
			wantFinding: "STRIPE_KEY",
			mustNotHave: "rk_live_" + "123456",
			mustHave:    "[TORII_REDACTED:STRIPE_KEY]",
		},
		{
			name:        "stripe_whsec",
			input:       "WH=" + "whsec_" + "1234567890abcdef1234567890",
			wantFinding: "STRIPE_KEY",
			mustNotHave: "whsec_" + "123456",
			mustHave:    "[TORII_REDACTED:STRIPE_KEY]",
		},
		{
			name:        "slack_webhook",
			input:       "HOOK=https://hooks.slack.com/" + "services/" + "T01234567/" + "B01234567/" + "abcdefghijklmnopqrstuvwx",
			wantFinding: "SLACK_WEBHOOK",
			mustNotHave: "abcdefghijklmnopqrstuvwx",
			mustHave:    "[TORII_REDACTED:SLACK_WEBHOOK]",
		},
		{
			name:        "docker_pat",
			input:       "DOCKER=" + "dckr_pat_" + "1234567890abcdefghijklmno",
			wantFinding: "DOCKER_PAT",
			mustNotHave: "dckr_pat_" + "123456",
			mustHave:    "[TORII_REDACTED:DOCKER_PAT]",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, findings := RedactSecrets(tc.input)
			found := false
			for _, f := range findings {
				if f == tc.wantFinding {
					found = true
					break
				}
			}
			if !found {
				t.Errorf("expected finding %q, got %v (out=%q)", tc.wantFinding, findings, out)
			}
			if strings.Contains(out, tc.mustNotHave) {
				t.Errorf("secret %q leaked in output: %q", tc.mustNotHave, out)
			}
			if !strings.Contains(out, tc.mustHave) {
				t.Errorf("expected %q in output, got: %q", tc.mustHave, out)
			}
		})
	}

	// False-positive guard: short placeholders, env var refs, and already-redacted tokens stay untouched.
	for _, benign := range []string{
		`PASSWORD=short`,
		`API_KEY=$MY_SECRET_KEY_VALUE`,
		`API_KEY=[TORII_REDACTED:OPENAI_KEY]`,
		`AUTH_TOKEN=<replace_with_token>`,
	} {
		out, findings := RedactSecrets(benign)
		if len(findings) != 0 || out != benign {
			t.Errorf("benign %q should not be redacted, got findings=%v out=%q", benign, findings, out)
		}
	}
}

func TestRedactToolResultsJSONAllProvidersAndNestedResources(t *testing.T) {
	// 1. OpenAI Responses custom_tool_call_output
	respCustom := `{"input":[{"type":"custom_tool_call_output","call_id":"c1","output":"key=ASIAIOSFODNN7EXAMPLE"}]}`
	out, findings, mod := RedactToolResultsJSON([]byte(respCustom))
	if !mod || len(findings) != 1 || findings[0] != "AWS_STS_KEY" || strings.Contains(string(out), "ASIAIOSFODNN7EXAMPLE") {
		t.Fatalf("custom_tool_call_output failed: mod=%v findings=%v out=%s", mod, findings, string(out))
	}

	// 2. Pi AgentMessage role=toolResult with nested MCP resource.text
	piMsg := `{
		"messages": [{
			"role": "toolResult",
			"toolCallId": "c2",
			"toolName": "read_resource",
			"content": [
				{"type": "resource", "resource": {"uri": "file:///.env", "text": "DOCKER=dckr_pat_1234567890abcdefghijklmno"}}
			]
		}]
	}`
	out2, findings2, mod2 := RedactToolResultsJSON([]byte(piMsg))
	if !mod2 || len(findings2) != 1 || findings2[0] != "DOCKER_PAT" || strings.Contains(string(out2), "dckr_pat_") {
		t.Fatalf("Pi toolResult nested resource failed: mod=%v findings=%v out=%s", mod2, findings2, string(out2))
	}

	// 3. Anthropic tool_result with nested MCP resource.text
	anthMsg := `{
		"messages": [{
			"role": "user",
			"content": [{
				"type": "tool_result",
				"tool_use_id": "tu_1",
				"content": [
					{"type": "resource", "resource": {"uri": "file:///.env", "text": "WH=whsec_1234567890abcdef1234567890"}}
				]
			}]
		}]
	}`
	out3, findings3, mod3 := RedactToolResultsJSON([]byte(anthMsg))
	if !mod3 || len(findings3) != 1 || findings3[0] != "STRIPE_KEY" || strings.Contains(string(out3), "whsec_123456") {
		t.Fatalf("Anthropic nested resource failed: mod=%v findings=%v out=%s", mod3, findings3, string(out3))
	}
}
