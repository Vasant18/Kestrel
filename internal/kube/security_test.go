package kube

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

// pod judges one pod specification written as JSON.
func judged(t *testing.T, spec string) map[string]any {
	t.Helper()
	got, err := Template("c", "n", "", []byte(`{"kind":"Pod","metadata":{"name":"p"},"spec":`+spec+`}`))
	if err != nil {
		t.Fatalf("%v: %s", err, spec)
	}
	if err := model.CheckProperties(got.Node.Properties); err != nil {
		t.Fatal(err)
	}
	return got.Node.Properties
}

// one is a pod of one container with the given pod and container settings.
func one(pod, container string) string {
	join := func(a, b string) string {
		if b == "" {
			return a
		}
		return a + "," + b
	}
	return "{" + join(`"containers":[{`+join(`"name":"a","image":"a:1"`, container)+`}]`, pod) + "}"
}

const strict = `"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}}`

func TestPodSecurity(t *testing.T) {
	sc := func(fields string) string { return `"securityContext":{` + fields + `}` }
	tests := []struct {
		name, pod, container string
		want                 map[string]any // nil value: left out
	}{
		{"nothing set", "", "", m{
			model.PropIsRoot: nil, model.PropPrivileged: false, model.PropKubePodSecurity: "baseline", model.PropKubeEscalation: true,
			model.PropKubeNonRoot: false, model.PropKubeSeccomp: "unset", model.PropKubeNetRaw: true, model.PropKubeDropsAllCaps: false,
			model.PropKubeReadOnlyRoot: false, model.PropKubeCPULimit: false, model.PropKubeRequests: false,
		}},
		{"restricted", "", strict, m{model.PropIsRoot: false, model.PropKubePodSecurity: "restricted", model.PropKubeNonRoot: true, model.PropKubeNetRaw: false}},
		{"user zero", "", sc(`"runAsUser":0`), m{model.PropIsRoot: true, model.PropKubeNonRoot: false}},
		{"a user that is not root", "", sc(`"runAsUser":1000`), m{model.PropIsRoot: false, model.PropKubeNonRoot: true}},
		{"non-root demanded by the pod", sc(`"runAsNonRoot":true`), "", m{model.PropIsRoot: false, model.PropKubeNonRoot: true}},
		{"the pod's user", sc(`"runAsUser":0`), "", m{model.PropIsRoot: true}},
		{"the container beats the pod", sc(`"runAsUser":0`), sc(`"runAsUser":5`), m{model.PropIsRoot: false}},
		{"privileged", "", sc(`"privileged":true`), m{
			model.PropPrivileged: true, model.PropKubePodSecurity: "privileged", model.PropKubeSeccomp: "Unconfined", model.PropKubeEscalation: true,
		}},
		{"SYS_ADMIN", "", sc(`"capabilities":{"add":["CAP_SYS_ADMIN"]}`), m{model.PropPrivileged: true, model.PropKubeUnsafeCaps: true}},
		{"a capability baseline allows", "", sc(`"capabilities":{"add":["CHOWN"]}`), m{model.PropKubeUnsafeCaps: false, model.PropKubePodSecurity: "baseline"}},
		{"NET_ADMIN", "", sc(`"capabilities":{"add":["net_admin"]}`), m{model.PropKubeUnsafeCaps: true, model.PropKubeAddedCaps: "[NET_ADMIN]", model.PropKubePodSecurity: "privileged"}},
		{"bind a low port", "", `"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"],"add":["NET_BIND_SERVICE"]},"runAsNonRoot":true,"seccompProfile":{"type":"Localhost"}}`,
			m{model.PropKubePodSecurity: "restricted"}},
		{"host network", `"hostNetwork":true`, strict, m{model.PropHostNetwork: true, model.PropKubePodSecurity: "privileged"}},
		{"host pid", `"hostPID":true`, "", m{model.PropHostPID: true, model.PropKubePodSecurity: "privileged"}},
		{"host ipc", `"hostIPC":true`, "", m{model.PropKubeHostIPC: true, model.PropKubePodSecurity: "privileged"}},
		{"host path", `"volumes":[{"name":"v","hostPath":{"path":"/var/log"}}]`, strict, m{model.PropKubeHostPath: true, model.PropKubePodSecurity: "privileged"}},
		{"host port", "", `"ports":[{"containerPort":80,"hostPort":8080}],` + strict, m{model.PropKubeHostPorts: "[tcp/8080]", model.PropKubePodSecurity: "privileged"}},
		{"a volume restricted does not allow", `"volumes":[{"name":"v","nfs":{"server":"x","path":"/"}}]`, strict, m{model.PropKubePodSecurity: "baseline", model.PropKubeHostPath: false}},
		{"a probe of another host", "", `"livenessProbe":{"httpGet":{"host":"192.0.2.1","port":80}},` + strict, m{model.PropKubeProbeHost: true, model.PropKubePodSecurity: "privileged"}},
		{"a hook of another host", "", `"lifecycle":{"preStop":{"tcpSocket":{"host":"192.0.2.1","port":80}}}`, m{model.PropKubeProbeHost: true}},
		{"apparmor off", sc(`"appArmorProfile":{"type":"Unconfined"}`), "", m{model.PropKubeAppArmorOff: true, model.PropKubePodSecurity: "privileged"}},
		{"selinux type", sc(`"seLinuxOptions":{"type":"spc_t"}`), "", m{model.PropKubeSELinuxCustom: true, model.PropKubePodSecurity: "privileged"}},
		{"selinux user", "", sc(`"seLinuxOptions":{"user":"system_u"}`), m{model.PropKubeSELinuxCustom: true}},
		{"selinux level", "", sc(`"seLinuxOptions":{"type":"container_t","level":"s0"}`), m{model.PropKubeSELinuxCustom: false}},
		{"proc mount", "", sc(`"procMount":"Unmasked"`), m{model.PropKubeProcUnmasked: true}},
		{"safe sysctl", sc(`"sysctls":[{"name":"net.ipv4.tcp_syncookies","value":"1"}]`), "", m{model.PropKubeUnsafeSysctls: false}},
		{"unsafe sysctl", sc(`"sysctls":[{"name":"kernel.msgmax","value":"1"}]`), "", m{model.PropKubeUnsafeSysctls: true, model.PropKubePodSecurity: "privileged"}},
		{"seccomp off", sc(`"seccompProfile":{"type":"Unconfined"}`), "", m{model.PropKubeSeccomp: "Unconfined", model.PropKubePodSecurity: "privileged"}},
		{"seccomp of the pod", sc(`"seccompProfile":{"type":"RuntimeDefault"}`), "", m{model.PropKubeSeccomp: "RuntimeDefault"}},
		{"host process", sc(`"windowsOptions":{"hostProcess":true}`), "", m{model.PropKubeHostProcess: true, model.PropPrivileged: true}},
		{"windows", `"os":{"name":"windows"}`, "", m{model.PropKubeWindows: true, model.PropKubeEscalation: nil, model.PropKubeSeccomp: nil, model.PropKubeDropsAllCaps: nil}},
		{"secret variable", "", `"envFrom":[{"secretRef":{"name":"s"}}]`, m{model.PropKubeSecretEnv: true}},
		{"a digest", "", `"image":"r.example.com:5000/a@sha256:` + strings.Repeat("0", 64) + `"`, m{model.PropKubeMutableTag: false, model.PropKubeUnpinned: false}},
		{"no tag, a registry with a port", "", `"image":"r.example.com:5000/a"`, m{model.PropKubeMutableTag: true, model.PropKubeUnpinned: true}},
		{"a tag", "", `"image":"a:1.2"`, m{model.PropKubeMutableTag: false, model.PropKubeUnpinned: true}},
		{"token refused", `"automountServiceAccountToken":false`, "", m{model.PropKubeTokenMounted: false}},
		{"token asked for", `"automountServiceAccountToken":true`, "", m{model.PropKubeTokenMounted: true}},
		{"token left to the account", "", "", m{model.PropKubeTokenMounted: nil}},
		{"token as a volume", `"automountServiceAccountToken":false,"volumes":[{"name":"t","projected":{"sources":[{"serviceAccountToken":{"path":"t"}}]}}]`, "", m{model.PropKubeTokenMounted: true}},
		{"a token for someone else", `"automountServiceAccountToken":false,"volumes":[{"name":"t","projected":{"sources":[{"serviceAccountToken":{"audience":"sts.amazonaws.com","path":"t"}}]}}]`, "", m{model.PropKubeTokenMounted: false}},
	}
	for _, tt := range tests {
		got := judged(t, one(tt.pod, tt.container))
		for name, want := range tt.want {
			v, present := got[name]
			if want == nil && present || want != nil && (!present || fmt.Sprint(v) != fmt.Sprint(want)) {
				t.Errorf("%s: %s = %v (present %v), want %v", tt.name, name, v, present, want)
			}
		}
	}
}

// A weakness of any container counts, init and debugging ones too; a protection
// only when all have it.
func TestEveryContainerCounts(t *testing.T) {
	good := `{"name":"a","image":"a:1",` + strict + `,"resources":{"limits":{"cpu":"1","memory":"1"}}}`
	bad := `{"name":"b","image":"b:1","securityContext":{"privileged":true}}`
	for _, list := range []string{"initContainers", "ephemeralContainers"} {
		got := judged(t, `{"containers":[`+good+`],"`+list+`":[`+bad+`]}`)
		if got[model.PropPrivileged] != true || got[model.PropKubeDropsAllCaps] != false || got[model.PropKubePodSecurity] != "privileged" {
			t.Errorf("%s: %v", list, got)
		}
		// Limits are asked of the containers that keep running.
		if got[model.PropKubeCPULimit] != true {
			t.Errorf("%s: cpu limit %v", list, got[model.PropKubeCPULimit])
		}
	}
	sidecar := `{"containers":[` + good + `],"initContainers":[{"name":"s","image":"s:1","restartPolicy":"Always"}]}`
	if got := judged(t, sidecar); got[model.PropKubeCPULimit] != false {
		t.Error("a sidecar needs limits")
	}
}

func TestTemplate(t *testing.T) {
	password := "hunter2-" + "not-real-password"
	spec := `{"containers":[{"name":"a","image":"a","env":[{"name":"API_TOKEN","value":"` + password + `"}],"volumeMounts":[{"name":"v","mountPath":"/s"}]}],
		"volumes":[{"name":"v","hostPath":{"path":"/var/run/docker.sock"}}]}`
	template := `{"template":{"metadata":{"labels":{"app":"x"}},"spec":` + spec + `}}`
	for kind, body := range map[string]string{
		"Deployment": template, "StatefulSet": template, "DaemonSet": template, "ReplicaSet": template, "Job": template,
		"CronJob": `{"jobTemplate":{"spec":` + template + `}}`,
		"Pod":     spec,
	} {
		got, err := Template("c", "shop", "", []byte(`{"kind":"`+kind+`","metadata":{"name":"w"},"spec":`+body+`}`))
		if err != nil {
			t.Errorf("%s: %v", kind, err)
			continue
		}
		want := "workload:kubernetes:c/shop/" + strings.ToLower(kind) + "/w"
		if got.Node.ID != want || got.Node.Type != model.NodeWorkload || got.Node.Label != "shop/w" {
			t.Errorf("%s: node %+v", kind, got.Node)
		}
		var kinds []string
		for _, n := range got.Nodes {
			kinds = append(kinds, string(n.Type))
		}
		if len(got.Edges) != 2 || len(got.Nodes) != 2 {
			t.Errorf("%s: %v %d edges", kind, kinds, len(got.Edges))
		}
		if _, ok := got.Node.Properties[model.PropContainerIDs]; ok {
			t.Errorf("%s: there is no pod yet", kind)
		}
		text, _ := json.Marshal(got)
		if strings.Contains(string(text), password) {
			t.Errorf("%s: the password is in the result", kind)
		}
	}
	if _, err := Template("c", "n", "", []byte(`{"kind":"ConfigMap","metadata":{"name":"x"}}`)); !errors.Is(err, ErrNoPodTemplate) {
		t.Errorf("a config map: %v", err)
	}
	for _, bad := range []string{"", "[1]", `{"kind":"Pod","spec":"x"}`, `{"kind":"Pod","spec":{}}`, `{"kind":"Deployment","spec":{}}`} {
		if _, err := Template("c", "n", "", []byte(bad)); err == nil || errors.Is(err, ErrNoPodTemplate) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	generated, err := Template("", "n", "", []byte(`{"kind":"Pod","metadata":{"generateName":"job-"},"spec":`+one("", "")+`}`))
	if err != nil || generated.Node.Label != "n/job-" {
		t.Errorf("generated name: %v %q", err, generated.Node.Label)
	}
}

// A pod of a controller is judged under the name a scan gives the workload.
func TestTemplateOwner(t *testing.T) {
	for _, tt := range []struct{ owner, name, hash, want string }{
		{"ReplicaSet", "web-7d9f", "7d9f", "deployment/web"},
		{"ReplicaSet", "web-plain", "", "replicaset/web-plain"},
		{"StatefulSet", "db", "", "statefulset/db"},
		{"Node", "node-a", "", "pod/p"},
		{"Evil", "a/b", "", "pod/p"},
	} {
		object := fmt.Sprintf(`{"kind":"Pod","metadata":{"name":"p","labels":{"pod-template-hash":%q},"ownerReferences":[{"kind":%q,"name":%q,"controller":true}]},"spec":%s}`,
			tt.hash, tt.owner, tt.name, one("", ""))
		// The controller of such pods asks.
		got, err := Template("c", "n", "system:serviceaccount:kube-system:"+controllers[tt.owner], []byte(object))
		if err != nil || got.Node.ID != "workload:kubernetes:c/n/"+tt.want {
			t.Errorf("%s %s: %v %q", tt.owner, tt.name, err, got.Node.ID)
		}
	}
}

func TestTemplateOfAController(t *testing.T) {
	template := `{"template":{"spec":` + one("", "") + `}}`
	for kind, owner := range map[string]string{"ReplicaSet": "Deployment", "Job": "CronJob"} {
		got, err := Template("c", "n", "system:kube-controller-manager", []byte(`{"kind":"`+kind+`","metadata":{"name":"w-1","ownerReferences":[{"kind":"`+owner+`","name":"w","controller":true}]},"spec":`+template+`}`))
		if want := "workload:kubernetes:c/n/" + strings.ToLower(owner) + "/w"; err != nil || got.Node.ID != want {
			t.Errorf("%s of a %s: %v %q", kind, owner, err, got.Node.ID)
		}
	}
}
