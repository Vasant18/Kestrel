package azure_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

type props = map[string]any

const (
	account    = "Microsoft.Storage/storageAccounts"
	container  = "Microsoft.Storage/storageAccounts/blobServices/containers"
	sqlType    = "Microsoft.Sql/servers"
	sqlDB      = "Microsoft.Sql/servers/databases"
	mysqlType  = "Microsoft.DBforMySQL/flexibleServers"
	pgType     = "Microsoft.DBforPostgreSQL/flexibleServers"
	cosmosType = "Microsoft.DocumentDB/databaseAccounts"
	aiType     = "Microsoft.CognitiveServices/accounts"
)

func with(base props, name string, value any) props {
	out := props{name: value}
	for k, v := range base {
		out[k] = v
	}
	return out
}

// Every rule fails once, passes once and is not judged once.
func TestRules(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]*rules.PostureRule{}
	for i := range set.Posture {
		if strings.HasPrefix(set.Posture[i].ID, "AZURE-") {
			byID[set.Posture[i].ID] = &set.Posture[i]
		}
	}
	// one adds a case for a rule that looks at one property.
	type cases struct{ fail, pass, unknown props }
	one := func(native, name string, bad, good any) cases {
		base := props{}
		if native != "" {
			base["native_type"] = native
		}
		return cases{with(base, name, bad), with(base, name, good), base}
	}
	linux := props{"os": "linux"}
	logs := props{"logging": true}
	audit := props{"native_type": sqlType, "logging": true}
	table := map[string]cases{
		"AZURE-IAM-001": one("", "azure_custom_owner_roles", 1, 0),
		"AZURE-IAM-002": one("", "azure_owners", 4, 3),
		"AZURE-IAM-003": one("", "azure_workload_owners", 1, 0),
		"AZURE-IAM-004": one("", "admin", true, false),
		"AZURE-IAM-005": one("", "escalates", true, false),
		"AZURE-IAM-006": one("", "federated_subjects",
			[]string{"token.actions.githubusercontent.com repo:example/app:pull_request"},
			[]string{"token.actions.githubusercontent.com repo:example/app:ref:refs/heads/main"}),
		"AZURE-STG-001": one(container, "public", true, false),
		"AZURE-STG-002": {props{"native_type": account, "engine": "storagev2", "public_access_block": false},
			props{"native_type": account, "engine": "storagev2", "public_access_block": true},
			props{"native_type": account, "engine": "storagev2"}},
		"AZURE-STG-003": one(account, "tls_required", false, true),
		"AZURE-STG-004": one(account, "min_tls", 1.0, 1.2),
		"AZURE-STG-005": one(account, "local_auth", true, false),
		"AZURE-STG-006": one(account, "azure_any_network", true, false),
		"AZURE-STG-007": {props{"native_type": account, "engine": "storagev2", "azure_soft_delete": false},
			props{"native_type": account, "engine": "storagev2", "azure_soft_delete": true},
			props{"native_type": account, "engine": "storagev2"}},
		"AZURE-STG-008": one(account, "public_endpoint", true, false),
		"AZURE-DB-001":  one(sqlType, "internet_exposed", true, false),
		"AZURE-DB-002":  one(cosmosType, "azure_services_allowed", true, false),
		"AZURE-DB-003":  one(sqlType, "logging", false, true),
		"AZURE-DB-004": {with(audit, "azure_audit_retention_days", 30),
			with(audit, "azure_audit_retention_days", 0), audit},
		"AZURE-DB-005": one(sqlType, "azure_entra_admin", false, true),
		"AZURE-DB-006": one(sqlDB, "encrypted", false, true),
		"AZURE-DB-007": one(sqlType, "customer_key", false, true),
		"AZURE-DB-008": one(pgType, "tls_required", false, true),
		"AZURE-DB-009": one(mysqlType, "min_tls", 1.1, 1.3),
		"AZURE-DB-010": one(cosmosType, "local_auth", true, false),
		"AZURE-DB-011": one(mysqlType, "internet_exposed", true, false),
		"AZURE-DB-012": one(cosmosType, "azure_any_network", true, false),
		"AZURE-DB-013": one(pgType, "azure_services_allowed", true, false),
		"AZURE-DB-014": one(pgType, "azure_entra_admin", false, true),
		"AZURE-DB-015": one(mysqlType, "tls_required", false, true),
		"AZURE-DB-016": one(sqlType, "min_tls", 1.0, 1.2),
		"AZURE-KV-001": {props{"deletion_protection": false, "azure_soft_delete": true},
			props{"deletion_protection": true, "azure_soft_delete": true}, props{"azure_soft_delete": true}},
		"AZURE-KV-002":  one("", "azure_rbac_authorization", false, true),
		"AZURE-KV-003":  one("", "azure_any_network", true, false),
		"AZURE-KV-004":  one("", "logging", false, true),
		"AZURE-NET-001": one("", "open_ports", []string{"tcp/22"}, []string{"tcp/443"}),
		"AZURE-NET-002": one("", "open_ports", []string{"all"}, []string{"tcp/1-1024"}),
		"AZURE-NET-003": one("", "open_ports", []string{"tcp/20-30"}, []string{}),
		"AZURE-NET-004": one("", "flow_logs", false, true),
		"AZURE-NET-005": {props{"flow_logs": true, "azure_flow_log_days": 90}, props{"flow_logs": true, "azure_flow_log_days": 91},
			props{"flow_logs": true}},
		"AZURE-NET-006": one("", "open_ports", []string{"tcp/3389"}, []string{"tcp/22"}),
		"AZURE-NET-007": one("", "open_ports", []string{"tcp/3389"}, []string{"tcp/22"}),
		"AZURE-NET-008": one("", "open_ports", []string{"tcp/1400-1500"}, []string{}),
		"AZURE-VM-001":  {with(linux, "azure_password_login", true), with(linux, "azure_password_login", false), linux},
		"AZURE-VM-002":  one("", "azure_secure_boot", false, true),
		"AZURE-VM-003": {props{"status": "attached", "customer_key": false}, props{"status": "attached", "customer_key": true},
			props{"status": "attached"}},
		"AZURE-VM-005": {props{"status": "unattached", "customer_key": false}, props{"status": "unattached", "customer_key": true},
			props{"status": "unattached"}},
		"AZURE-VM-004":  one("", "public_endpoint", true, false),
		"AZURE-APP-001": one("", "tls_required", false, true),
		"AZURE-APP-002": one("", "min_tls", 1.0, 1.2),
		"AZURE-APP-003": one("", "azure_plain_ftp", true, false),
		"AZURE-APP-004": one("", "azure_remote_debugging", true, false),
		"AZURE-AKS-001": one("", "internet_exposed", true, false),
		"AZURE-AKS-002": one("", "local_auth", true, false),
		"AZURE-AKS-003": one("", "azure_kubernetes_rbac", false, true),
		"AZURE-AKS-004": one("", "network_policy", false, true),
		"AZURE-ACR-001": one("", "anonymous_access", true, false),
		"AZURE-ACR-002": one("", "local_auth", true, false),
		"AZURE-AI-001":  one("", "azure_any_network", true, false),
		"AZURE-AI-002":  one(aiType, "local_auth", true, false),
		"AZURE-MSG-001": one("", "local_auth", true, false),
		"AZURE-MSG-002": one("", "min_tls", 1.0, 1.2),
		"AZURE-LOG-001": one("", "logging", false, true),
		"AZURE-LOG-002": {with(logs, "azure_log_categories_off", []string{"Policy"}), with(logs, "azure_log_categories_off", []string{}), logs},
		"AZURE-LOG-003": one("", "azure_unalerted_changes", []string{"Microsoft.KeyVault/vaults/delete"}, []string{}),
		"AZURE-DEF-001": one("", "azure_defender_off", []string{"Arm"}, []string{}),
	}
	for id := range byID {
		if _, ok := table[id]; !ok {
			t.Errorf("%s has no cases", id)
		}
	}
	for id, c := range table {
		r := byID[id]
		if r == nil {
			t.Errorf("no rule %s", id)
			continue
		}
		for _, x := range []struct {
			name string
			p    props
			want graph.Verdict
		}{{"fail", c.fail, graph.Fails}, {"pass", c.pass, graph.Passes}, {"unknown", c.unknown, graph.NotJudged}} {
			if err := model.CheckProperties(x.p); err != nil {
				t.Errorf("%s %s: %v", id, x.name, err)
			}
			got, _ := graph.JudgePosture(r, model.Node{ID: "x", Type: r.Resource, Properties: x.p}, time.Now())
			if got != x.want {
				t.Errorf("%s %s: verdict %d, want %d", id, x.name, got, x.want)
			}
		}
		if r.Provider != "azure" {
			t.Errorf("%s: provider %q", id, r.Provider)
		}
	}
}

// The built-in rules find what the example subscription has wrong, and leave
// nothing unjudged because a resource of another kind has no such setting.
func TestRulesOnASubscription(t *testing.T) {
	scan := scanOf(t, newFake(t), nil)
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	_, e := graph.Judge([]model.Scan{*scan}, set, scan.TakenAt)
	found := map[string]int{}
	for _, f := range e.Findings {
		found[f.RuleID]++
	}
	for id, n := range map[string]int{
		"AZURE-STG-001": 1, "AZURE-STG-002": 1, "AZURE-NET-001": 1, "AZURE-NET-003": 2, "AZURE-DB-001": 1,
		"AZURE-DB-006": 1, "AZURE-IAM-003": 1, "AZURE-IAM-006": 1, "AZURE-IAM-004": 0, "AZURE-NET-006": 0, "AZURE-NET-007": 0, "AZURE-DB-012": 0, "AZURE-KV-004": 1,
		"AZURE-VM-001": 1, "AZURE-VM-002": 2, "AZURE-AKS-001": 1, "AZURE-LOG-003": 1,
	} {
		if found[id] != n {
			t.Errorf("%s: %d findings, want %d", id, found[id], n)
		}
	}
	for _, w := range e.Warnings {
		if strings.HasPrefix(w, "AZURE-") {
			t.Errorf("warning: %q", w)
		}
	}
}
