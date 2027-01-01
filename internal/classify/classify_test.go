package classify

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestIsSecret(t *testing.T) {
	tests := []struct {
		name, value string
		want        bool
	}{
		{"AWS_SECRET_ACCESS_KEY", "AKIAIOSFODNN7EXAMPLE", true},
		{"DB_PASSWORD", "hunter2!", true},
		{"MYSQL_ROOT_PASSWD", "x1y2", true},
		{"DB_PASS", "correct-horse", true},
		{"MYSQL_PWD", "correct-horse", true},
		{"API_KEY", "abc123def", true},
		{"apikey", "abc123def", true},
		{"GITLAB_TOKEN", "glpat-zzz", true},
		{"SSH_PRIVATE_KEY", "c3NoLXJzYQ", true},
		{"GOOGLE_CREDENTIALS", `{"type":"service_account"}`, true},
		{"HARMLESS", "AKIAIOSFODNN7EXAMPLE", true},
		{"HARMLESS", "ghp_" + strings.Repeat("a", 36), true},
		{"HARMLESS", "-----BEGIN RSA PRIVATE KEY-----", true},
		{"DATABASE_URL", "postgres://app:s3cret@db:5432/app", true},
		{"HARMLESS", "sk-" + strings.Repeat("a", 30), true},
		{"PASSWORD_FILE", "AKIAIOSFODNN7EXAMPLE", true},
		{"DB_PASSWORD_FILE", "db-password", false},
		{"TOKEN_PATH", "tokens", false},
		{"PASSWORD", "", false},
		{"TOKENIZERS_PARALLELISM", "false", false},
		{"PASSWORD_MIN_LENGTH", "12", false},
		{"TOKEN_TTL", "1h30m", false},
		{"MYSQL_ROOT_PASSWORD", "12345678", true},
		{"DB_PASS", "90210", true},
		{"AWS_SECRET_ACCESS_KEY", "/wJalrXUtnFEMIK7MDENGbPxRfiCYzzzz", true},
		{"APP_SECRET", "5m", true},
		{"MYSQL_ALLOW_EMPTY_PASSWORD", "yes", false},
		{"REQUIRE_PASSWORD", "1", false},
		{"DB_PASSWORD", "/run/secrets/db", false},
		{"SECRET_DIR", "/run/secrets/db", false},
		{"PWD", "somewhere", false},
		{"OLDPWD", "somewhere", false},
		{"PATH", "/usr/bin", false},
		{"COMPASS_MODE", "fast", false},
		{"DATABASE_URL", "postgres://db:5432/app", false},
		{"DB_SECRET_ARN", "arn:aws:secretsmanager:eu-west-1:111122223333:secret:db", false},
		{"DB_SECRET_NAME", "prod/db", false},
		{"DB_SECRET_ID", "prod/db", false},
		{"VAULT_SECRET_ID", "841771dc-11c9-bbc7-bcac-6a3945a69cd9", true},
		{"SIGNING_TOKEN", "arn:aws:kms:eu-west-1:111122223333:key/1", false},
		{"HARMLESS", "DefaultEndpointsProtocol=https;AccountName=a;AccountKey=" + strings.Repeat("a", 86) + "==", true},
		{"APP_NAME", "disk-" + strings.Repeat("a", 30), false},
	}
	for _, tt := range tests {
		if got := IsSecret(tt.name, tt.value); got != tt.want {
			t.Errorf("IsSecret(%q, %q) = %v", tt.name, tt.value, got)
		}
	}
}

func TestVariables(t *testing.T) {
	got := Variables([]string{"B_TOKEN=zz9", "A_KEY=AKIAIOSFODNN7EXAMPLE", "C_TOKEN=zz9", "C_TOKEN=", "NOVALUE", "=x"})
	want := []Variable{{Name: "A_KEY", KeyID: "AKIAIOSFODNN7EXAMPLE"}, {Name: "B_TOKEN"}}
	if !slices.Equal(got, want) {
		t.Errorf("Variables = %v", got)
	}
}

func repeat(n int, line func(int) string) string {
	var b strings.Builder
	for i := range n {
		b.WriteString(line(i) + "\n")
	}
	return b.String()
}

func TestSample(t *testing.T) {
	cards := "4012 8888 8888 1881\n5105-1051-0510-5100\n378282246310005\n"
	tests := []struct {
		name, data string
		want       []Hit
	}{
		{"cards", cards, []Hit{{PaymentCard, 3}}},
		{"two cards are too few", "4012888888881881 5105105105105100", nil},
		{"one card many times", strings.Repeat("4012888888881881\n", 50), nil},
		{"numbers that fail the check digit", "4012888888881882 5105105105105101 378282246310006", nil},
		{"long ids that pass the check digit", "9999999999999995 8888888888888888 1111111111111117", nil},
		{"social security numbers", "ssn\n123-45-6789\n234-56-7890\n345-67-8901", []Hit{{SSN, 3}}},
		{"the same numbers without the word", "123-45-6789\n234-56-7890\n345-67-8901", nil},
		{"numbers that are never issued", "ssn 000-45-6789 666-56-7890 900-67-8901 123-00-6789 123-45-0000", nil},
		{"ibans", "DE89 3704 0044 0532 0130 00\nGB82WEST12345698765432\nFR1420041010050500013M02606", []Hit{{IBAN, 3}}},
		{"ibans with a wrong check", "DE88370400440532013000\nGB81WEST12345698765432\nFR1320041010050500013M02606", nil},
		{"addresses", repeat(12, func(i int) string { return fmt.Sprintf("user%d@example.com", i) }), []Hit{{Email, 12}}},
		{"few addresses", repeat(9, func(i int) string { return fmt.Sprintf("user%d@example.com", i) }), nil},
		{"phones", "phone\n" + repeat(10, func(i int) string { return fmt.Sprintf("212-555-01%02d", i) }), []Hit{{Phone, 10}}},
		{"private key", "-----BEGIN OPENSSH PRIVATE KEY-----", []Hit{{PrivateKey, 1}}},
		{"credential", "key = AKIAIOSFODNN7EXAMPLE", []Hit{{Credential, 1}}},
		{"diagnoses", "patient\nE11.9\nI10.0\nJ45.909\nF32.1\nM54.5", []Hit{{HealthCode, 5}}},
		{"versions", "E11.9 I10.0 J45.909 F32.1 M54.5", nil},
		{"text", "nothing to see here, build 2026-12-31 10:20:30", nil},
	}
	for _, tt := range tests {
		if got := Sample([]byte(tt.data)); !slices.Equal(got, tt.want) {
			t.Errorf("%s: %v, want %v", tt.name, got, tt.want)
		}
	}
	for _, d := range detectors {
		if ClassSeverity[d.class] == "" {
			t.Errorf("%s has no severity", d.class)
		}
	}
}

func TestReadable(t *testing.T) {
	if !Readable([]byte("a,b\n")) || !Readable(nil) || Readable([]byte("PK\x03\x04\x00")) {
		t.Error("text and binary are not told apart")
	}
}

// A column is often named with more than the word itself.
func TestSampleColumnNames(t *testing.T) {
	numbers := "\n1,212-45-6789\n2,313-54-9876\n3,415-23-1234\n4,516-78-4321\n"
	for header, want := range map[string]bool{
		"ssn": true, "SSN": true, "customer_ssn": true, "userSsn": true, "userSSN": true, "employee_social_security": true,
		"employeeSocialSecurityNumber": true, "SSNumber": true, "ssn_hash": true, "SSNValue": true, "ssn2": true, "addr2Ssn": true,
		"social-security": true, "Social Security": true,
		// The letters are there and the word is not.
		"classname": false, "className": false, "passname": false, "passName": false, "mission": false, "lesson": false,
		"associal_security": false,
	} {
		got := Sample([]byte("id," + header + numbers))
		if (len(got) == 1 && got[0].Class == SSN) != want {
			t.Errorf("column %q: %v, want found %v", header, got, want)
		}
	}

	phones := repeat(10, func(i int) string { return fmt.Sprintf("212-555-01%02d", i) })
	for header, want := range map[string]bool{
		"phone": true, "home_phone": true, "homePhone": true, "telephone": true, "tel": true, "customer_tel": true,
		"userTel": true, "tel2": true, "TEL_NO": true, "mobile": true, "user_mobile": true, "userMobile": true,
		"mobileNumber": true, "cell": true, "cell_number": true, "cellPhone": true, "home_cell": true, "cellular": true,
		"hotel": false, "intel": false, "excel": false, "cancellation": false, "miscellaneous": false, "automobile": false,
	} {
		got := Sample([]byte(header + "\n" + phones))
		if (len(got) == 1 && got[0].Class == Phone) != want {
			t.Errorf("column %q: %v, want found %v", header, got, want)
		}
	}

	codes := "\nE11.9\nI10.0\nJ45.909\nF32.1\nM54.5\n"
	for _, header := range []string{"icd10", "icd_10", "icdCode10 icd-10", "patient_code", "primaryDiagnosis"} {
		if got := Sample([]byte(header + codes)); len(got) != 1 || got[0].Class != HealthCode {
			t.Errorf("column %q: %v", header, got)
		}
	}
}
