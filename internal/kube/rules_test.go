package kube_test

import (
	"slices"
	"testing"
	"time"

	"github.com/Vasant18/Kestrel/internal/graph"
	"github.com/Vasant18/Kestrel/internal/kube"
	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

type props = map[string]any

// Every Kubernetes rule is judged once failing, once passing and once with what
// it asks for unknown.
func TestRules(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	// with joins properties: what has to hold before a rule applies, and more.
	with := func(base props, more ...props) props {
		out := props{}
		for _, p := range append([]props{base}, more...) {
			for k, v := range p {
				out[k] = v
			}
		}
		return out
	}
	system := props{model.PropKubeSystem: false}
	ordinary := with(system, props{model.PropAdmin: false})
	flag := func(property string, bad bool, applies ...props) [3]props {
		base := with(props{}, applies...)
		return [3]props{with(base, props{property: bad}), with(base, props{property: !bad}), base}
	}
	way := func(method string) [3]props {
		return [3]props{
			with(ordinary, props{model.PropEscalation: []string{method}}),
			with(ordinary, props{model.PropEscalation: []string{}}), ordinary,
		}
	}
	cases := map[string][3]props{
		"KUBE-WL-001": flag(model.PropPrivileged, true),
		"KUBE-WL-002": flag(model.PropHostPID, true),
		"KUBE-WL-003": flag(model.PropKubeHostIPC, true),
		"KUBE-WL-004": flag(model.PropHostNetwork, true),
		"KUBE-WL-005": flag(model.PropKubeSensitivePath, true),
		"KUBE-WL-006": flag(model.PropKubeHostPath, true),
		"KUBE-WL-007": flag(model.PropKubeUnsafeCaps, true),
		"KUBE-WL-008": flag(model.PropKubeEscalation, true),
		"KUBE-WL-009": flag(model.PropIsRoot, true),
		"KUBE-WL-010": flag(model.PropKubeNonRoot, false),
		"KUBE-WL-011": flag(model.PropKubeNetRaw, true),
		"KUBE-WL-012": flag(model.PropKubeDropsAllCaps, false),
		"KUBE-WL-013": {{model.PropKubeSeccomp: "unset"}, {model.PropKubeSeccomp: "RuntimeDefault"}, {}},
		"KUBE-WL-014": flag(model.PropKubeReadOnlyRoot, false),
		"KUBE-WL-015": {{model.PropKubeHostPorts: []string{"tcp/80"}}, {model.PropKubeHostPorts: []string{}}, {}},
		"KUBE-WL-016": flag(model.PropKubeHostProcess, true),
		"KUBE-WL-017": {
			{model.PropKubeProcUnmasked: true},
			{model.PropKubeAppArmorOff: false, model.PropKubeSELinuxCustom: false, model.PropKubeProcUnmasked: false, model.PropKubeUnsafeSysctls: false},
			{},
		},
		"KUBE-WL-018": flag(model.PropKubeProbeHost, true),
		"KUBE-WL-019": flag(model.PropKubeMemoryLimit, false),
		"KUBE-WL-020": flag(model.PropKubeCPULimit, false),
		"KUBE-WL-021": {
			{model.PropKubeBatch: false, model.PropKubeLivenessProbe: true, model.PropKubeReadinessProbe: false},
			{model.PropKubeBatch: false, model.PropKubeLivenessProbe: true, model.PropKubeReadinessProbe: true},
			{model.PropKubeBatch: false},
		},
		"KUBE-WL-022": flag(model.PropKubeMutableTag, true),
		"KUBE-WL-023": flag(model.PropKubeLiteralSecret, true),
		"KUBE-WL-024": flag(model.PropKubeSecretEnv, true),
		"KUBE-WL-025": flag(model.PropKubeTokenMounted, true, props{model.PropKubeDefaultAccount: true}),
		"KUBE-WL-026": {{model.PropKubeNamespace: "default"}, {model.PropKubeNamespace: "shop"}, {}},
		"KUBE-WL-027": flag(model.PropNetworkPolicy, false, props{model.PropExposed: true}),
		"KUBE-NS-001": flag(model.PropKubeNamespacePolicy, false, system),
		"KUBE-NS-002": {
			with(system, props{model.PropKubeEnforcedLevel: "none"}),
			with(system, props{model.PropKubeEnforcedLevel: "baseline"}), system,
		},
		"KUBE-CL-001":   flag(model.PropKubeAdmission, false),
		"KUBE-RBAC-001": flag(model.PropAdmin, true, system),
		"KUBE-RBAC-002": flag(model.PropKubeGrants, true, props{model.PropIdentityKind: model.IdentityEveryone}),
		"KUBE-RBAC-003": flag(model.PropKubeGrants, true, props{model.PropIdentityKind: model.IdentityAnySignedIn}),
		"KUBE-RBAC-004": flag(model.PropKubeWildcard, true, ordinary),
		"KUBE-RBAC-005": flag(model.PropKubeReadsSecrets, true, ordinary),
		"KUBE-RBAC-006": way("impersonate"),
		"KUBE-RBAC-007": flag(model.PropKubeCreatesPods, true, ordinary),
		"KUBE-RBAC-008": flag(model.PropKubeNodesProxy, true, ordinary),
		"KUBE-RBAC-009": way("webhook-write"),
		"KUBE-RBAC-010": way("persistentvolume-create"),
		"KUBE-RBAC-011": way("csr-approve"),
		"KUBE-RBAC-012": way("token-create"),
		"KUBE-RBAC-013": flag(model.PropKubeGrants, true, system, props{model.PropKubeDefaultAccount: true}),
		"KUBE-NET-001":  flag(model.PropKubeTLS, false, props{model.PropNativeType: "Ingress", model.PropExposed: true}),
	}

	var ids []string
	for _, r := range set.Posture {
		if r.Provider != model.SourceKubernetes {
			continue
		}
		ids = append(ids, r.ID)
		c, ok := cases[r.ID]
		if !ok {
			t.Errorf("%s has no case", r.ID)
			continue
		}
		for i, want := range []graph.Verdict{graph.Fails, graph.Passes, graph.NotJudged} {
			if err := model.CheckProperties(c[i]); err != nil {
				t.Fatalf("%s: %v", r.ID, err)
			}
			got, _ := graph.JudgePosture(&r, model.Node{Type: r.Resource, Properties: c[i]}, time.Now())
			if got != want {
				t.Errorf("%s case %d: verdict %d, want %d (%v)", r.ID, i, got, want, c[i])
			}
		}
		if r.Severity == model.SeverityCritical && r.ID != "KUBE-RBAC-002" {
			t.Errorf("%s: CRITICAL is for what anyone can do", r.ID)
		}
	}
	for id := range cases {
		if !slices.Contains(ids, id) {
			t.Errorf("there is a case for %s and no rule", id)
		}
	}
}

// A rule judged at admission may only ask what a pod's own specification says.
func TestAdmissionRulesCanBeJudgedFromASpecification(t *testing.T) {
	set, err := rules.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	judged, err := kube.Template("", "shop", "", []byte(`{"kind":"Pod","metadata":{"name":"p"},"spec":{"automountServiceAccountToken":false,"containers":[{"name":"c","image":"c:1"}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, r := range set.Posture {
		if !r.Admission || r.Provider != model.SourceKubernetes {
			continue
		}
		count++
		if r.Resource != model.NodeWorkload {
			t.Errorf("%s: admission judges workloads only", r.ID)
		}
		// is_root is unknown when neither the pod nor the image says.
		if v, missing := graph.JudgePosture(&r, judged.Node, time.Now()); v == graph.NotJudged && missing != model.PropIsRoot {
			t.Errorf("%s can not be judged: %s", r.ID, missing)
		}
	}
	if count < 15 {
		t.Errorf("only %d rules", count)
	}
}
