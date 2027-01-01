package gcp_test

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/compliance"
	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

type props = map[string]any

func with(base props, name string, value any) props {
	out := props{name: value}
	for k, v := range base {
		out[k] = v
	}
	return out
}

type ruleCases struct{ fail, pass, unknown props }

// one is for a rule that looks at one property, on resources of a kind when
// native is given.
func one(native, name string, bad, good any) ruleCases {
	base := props{}
	if native != "" {
		base["native_type"] = native
	}
	return ruleCases{with(base, name, bad), with(base, name, good), base}
}

// Every rule of the file fails once, passes once and is not judged once.
func TestRules(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	byID := map[string]*rules.PostureRule{}
	for i := range set.Posture {
		if strings.HasPrefix(set.Posture[i].ID, "GCP-") {
			byID[set.Posture[i].ID] = &set.Posture[i]
		}
	}
	account := props{"gcp_principal_type": "serviceAccount"}
	old := "2020-01-01T00:00:00Z"
	now := model.FormatTime(time.Now())
	key := props{"active": true}
	defaultSA := props{"native_type": "compute.googleapis.com/Instance", "gcp_default_service_account": true}
	const (
		sql     = "sqladmin.googleapis.com/Instance"
		dataset = "bigquery.googleapis.com/Dataset"
		network = "compute.googleapis.com/Network"
		subnet  = "compute.googleapis.com/Subnetwork"
		tls     = "compute.googleapis.com/TlsForwardingRule"
		kmsKey  = "cloudkms.googleapis.com/CryptoKey"
		push    = "pubsub.googleapis.com/PushSubscription"
		book    = "notebooks.googleapis.com/Instance"
	)
	open := func(port string) ruleCases { return one("", "open_ports", []string{port}, []string{"tcp/80"}) }
	table := map[string]ruleCases{
		"GCP-IAM-001": {with(account, "admin", true), with(account, "admin", false), account},
		"GCP-IAM-003": {with(account, "gcp_user_managed_keys", 1), with(account, "gcp_user_managed_keys", 0), account},
		"GCP-IAM-004": {with(key, "created_at", old), with(key, "created_at", now), key},
		"GCP-IAM-005": {with(account, "assumable_by_anyone", true), with(account, "assumable_by_anyone", false), account},
		"GCP-IAM-006": {with(account, "gcp_pool_wide_trust", true), with(account, "gcp_pool_wide_trust", false), account},
		"GCP-IAM-007": one("", "gcp_act_as_members", 2, 0),
		"GCP-IAM-008": one("", "gcp_consumer_accounts", 1, 0),
		"GCP-GCS-001": one("", "public", true, false),
		"GCP-GCS-002": one("", "gcp_public_write", true, false),
		"GCP-GCS-003": one("", "gcp_uniform_access", false, true),
		"GCP-GCS-004": one("", "public_access_block", false, true),
		"GCP-NET-001": open("tcp/22"),
		"GCP-NET-002": open("tcp/3000-4000"),
		"GCP-NET-003": open("tcp/5432"),
		"GCP-NET-004": open("all"),
		"GCP-NET-005": one(network, "gcp_default_network", true, false),
		"GCP-NET-006": one(network, "gcp_legacy_network", true, false),
		"GCP-NET-007": one(subnet, "flow_logs", false, true),
		"GCP-NET-008": one(tls, "min_tls", 1.0, 1.2),
		"GCP-VM-001":  {with(defaultSA, "gcp_full_api_access", true), with(defaultSA, "gcp_full_api_access", false), defaultSA},
		"GCP-VM-002":  one("compute.googleapis.com/Instance", "gcp_default_service_account", true, false),
		"GCP-VM-003": {props{"gcp_block_project_keys": false, "gcp_os_login": false},
			props{"gcp_block_project_keys": false, "gcp_os_login": true}, props{"gcp_block_project_keys": false}},
		"GCP-VM-004": one("", "gcp_serial_port", true, false),
		"GCP-VM-005": one("", "gcp_os_login", false, true),
		"GCP-VM-006": one("compute.googleapis.com/Instance", "gcp_ip_forward", true, false),
		"GCP-VM-007": {props{"gcp_vtpm": false},
			props{"gcp_vtpm": true, "gcp_integrity_monitoring": true}, props{"gcp_vtpm": true}},
		"GCP-VM-009":  one("", "gcp_secure_boot", false, true),
		"GCP-VM-008":  one("", "public_endpoint", true, false),
		"GCP-IMG-001": one("", "public", true, false),
		"GCP-SQL-001": one(sql, "internet_exposed", true, false),
		"GCP-SQL-002": one(sql, "public_endpoint", true, false),
		"GCP-SQL-003": one(sql, "tls_required", false, true),
		"GCP-SQL-004": one(sql, "backup", false, true),
		"GCP-BQ-001":  one(dataset, "public", true, false),
		"GCP-GKE-001": one("", "internet_exposed", true, false),
		"GCP-GKE-002": one("", "gcp_legacy_abac", true, false),
		"GCP-GKE-003": {props{"gcp_workload_identity": false},
			props{"gcp_workload_identity": true, "gcp_gke_metadata_server": true}, props{"gcp_workload_identity": true}},
		"GCP-GKE-004": one("", "gcp_default_service_account", true, false),
		"GCP-GKE-005": one("", "network_policy", false, true),
		"GCP-GKE-006": {props{"gcp_basic_auth": true},
			props{"gcp_basic_auth": false, "gcp_client_certificate": false}, props{"gcp_basic_auth": false}},
		"GCP-RUN-001": one("", "public", true, false),
		"GCP-FN-001":  one("", "public", true, false),
		"GCP-AR-001":  one("", "public", true, false),
		"GCP-SEC-001": one("", "public", true, false),
		"GCP-KMS-001": one("", "public", true, false),
		"GCP-KMS-002": {props{"native_type": kmsKey, "rotation": true, "gcp_rotation_days": 365},
			props{"native_type": kmsKey, "rotation": true, "gcp_rotation_days": 90}, props{"native_type": kmsKey}},
		"GCP-PUB-001": one("", "public", true, false),
		"GCP-PUB-002": one(push, "gcp_push_https", false, true),
		"GCP-LOG-001": one("", "gcp_data_access_logs", false, true),
		"GCP-LOG-002": one("", "gcp_log_sink_all", false, true),
		"GCP-AI-001":  one(book, "public_endpoint", true, false),
		"GCP-AI-002":  one(book, "public", true, false),
	}
	// It does not wait to know that the account is no administrator.
	table["GCP-IAM-002"] = ruleCases{with(account, "escalates", true), with(account, "escalates", false), account}
	for id := range byID {
		if _, ok := table[id]; !ok {
			t.Errorf("%s has no cases", id)
		}
	}
	for id, c := range table {
		r := byID[id]
		if r == nil {
			t.Errorf("there is no rule %s", id)
			continue
		}
		for name, test := range map[string]struct {
			properties props
			want       graph.Verdict
		}{"fail": {c.fail, graph.Fails}, "pass": {c.pass, graph.Passes}, "unknown": {c.unknown, graph.NotJudged}} {
			if err := model.CheckProperties(test.properties); err != nil {
				t.Errorf("%s %s: %v", id, name, err)
			}
			n := model.Node{ID: "x", Type: r.Resource, Properties: test.properties}
			if got, _ := graph.JudgePosture(r, n, time.Now()); got != test.want {
				t.Errorf("%s %s: verdict %d, want %d", id, name, got, test.want)
			}
		}
	}
}

// A scan of the fixture answers every rule about every resource it holds: a
// rule that asks for something the collector never sets would show here.
func TestEveryRuleIsJudged(t *testing.T) {
	scan := fixtureScan(t)
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	_, evaluation := graph.Judge([]model.Scan{*scan}, set, time.Now())
	for _, w := range evaluation.Warnings {
		if strings.HasPrefix(w, "GCP-") {
			t.Error(w)
		}
	}
}

// The control asks that service accounts hold no administrator role. Kestrel
// judges Owner only, so a pass says it was partly checked.
func TestControlOnAdministratorRolesIsPartial(t *testing.T) {
	scan := fixtureScan(t)
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	_, evaluation := graph.Judge([]model.Scan{*scan}, set, time.Now())
	report, err := compliance.Judge("cis-gcp-4.0.0", set, evaluation.Checks, evaluation.TakenAt, evaluation.Complete)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range report.Controls {
		if c.ID != "1.5" {
			continue
		}
		if !c.Partial || !strings.Contains(c.Title, "Owner") {
			t.Errorf("partial %v: %q", c.Partial, c.Title)
		}
		return
	}
	t.Error("there is no control 1.5")
}

// The benchmark leaves the nodes of GKE out of the controls on the default
// account and on IP forwarding, and asks Shielded VMs for vTPM and integrity
// monitoring, not for Secure Boot.
func TestFindingsFailOnlyTheirControl(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	// The controls that a machine with these properties fails.
	failed := func(p props) (out []string) {
		for i := range set.Posture {
			r := &set.Posture[i]
			if r.Provider != "gcp" || r.Resource != model.NodeMachine {
				continue
			}
			if v, _ := graph.JudgePosture(r, model.Node{ID: "x", Type: r.Resource, Properties: p}, time.Now()); v == graph.Fails {
				out = append(out, r.Controls["cis-gcp-4.0.0"]...)
			}
		}
		slices.Sort(out)
		return out
	}
	node := props{"native_type": "compute.googleapis.com/GKENode", "gcp_default_service_account": true,
		"gcp_full_api_access": true, "gcp_ip_forward": true}
	if got := failed(node); got != nil {
		t.Errorf("a GKE node fails %q", got)
	}
	machine := maps.Clone(node)
	machine["native_type"] = "compute.googleapis.com/Instance"
	if got := failed(machine); !slices.Equal(got, []string{"4.1", "4.2", "4.6"}) {
		t.Errorf("a machine fails %q", got)
	}
	if got := failed(props{"gcp_secure_boot": false, "gcp_vtpm": true, "gcp_integrity_monitoring": true}); got != nil {
		t.Errorf("Secure Boot off fails %q", got)
	}
	if got := failed(props{"gcp_secure_boot": true, "gcp_vtpm": false, "gcp_integrity_monitoring": true}); !slices.Equal(got, []string{"4.8"}) {
		t.Errorf("vTPM off fails %q", got)
	}
}

// A public address behind a list of networks is not reachable from untrusted
// ones, so it fails only what asks about the address itself.
func TestPublicAddressAloneIsNotReachable(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range set.Posture {
		if r.ID == "GCP-SQL-002" && len(r.Controls["pci-dss-4.0"]) != 0 {
			t.Errorf("fails PCI %q", r.Controls["pci-dss-4.0"])
		}
	}
}
