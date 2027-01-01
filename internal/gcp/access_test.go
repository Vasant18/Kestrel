package gcp

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

var testRoles = map[string][]string{
	"roles/owner":        {"resourcemanager.projects.setIamPolicy", "resourcemanager.projects.delete", "iam.serviceAccounts.actAs", "storage.objects.get"},
	"roles/editor":       {"iam.serviceAccounts.actAs", "storage.objects.get", "storage.objects.create"},
	"roles/reader":       {"storage.objects.get"},
	"roles/writer":       {"storage.objects.create"},
	"roles/policy":       {"storage.buckets.setIamPolicy"},
	"roles/iamAdmin":     {"resourcemanager.projects.setIamPolicy"},
	"roles/actAs":        {"iam.serviceAccounts.actAs"},
	"roles/token":        {"iam.serviceAccounts.getAccessToken"},
	"roles/sign":         {"iam.serviceAccounts.signJwt"},
	"roles/keys":         {"iam.serviceAccountKeys.create"},
	"roles/saAdmin":      {"iam.serviceAccounts.setIamPolicy"},
	"roles/openid":       {"iam.serviceAccounts.getOpenIdToken"},
	"roles/secretViewer": {"secretmanager.secrets.get"},
}

const (
	strong = "strong@demo-project.iam.gserviceaccount.com"
	weak   = "weak@demo-project.iam.gserviceaccount.com"
	store  = "bucket:gcp:b"
)

func bind(role string, members ...string) binding { return binding{Role: role, Members: members} }

func on(bindings ...binding) *policy { return &policy{Bindings: bindings} }

// run evaluates project bindings and the policy of one bucket, with a strong
// account that owns the project and a weak one with the given policy.
func run(above []binding, bucketPolicy, weakPolicy *policy) *result {
	e := &evaluation{project: "demo-project", number: "111122223333", roles: testRoles,
		above: append([]binding{bind("roles/owner", "serviceAccount:"+strong)}, above...),
		targets: []target{
			{node: store, kind: tBucket, policy: bucketPolicy},
			{node: serviceAccountNode(strong), kind: tServiceAccount, email: strong},
			{node: serviceAccountNode(weak), kind: tServiceAccount, email: weak, policy: weakPolicy},
		}}
	return e.evaluate()
}

// grantsOf lists the grants of a member as "TYPE target", with "?" for a
// condition.
func grantsOf(r *result, member string) []string {
	var out []string
	for _, g := range r.grants {
		if g.from != member {
			continue
		}
		to := g.to
		switch {
		case to == "":
			to = "account"
		case to == store:
			to = "bucket"
		default:
			to = to[strings.LastIndexByte(to, '/')+1:]
			to, _, _ = strings.Cut(to, "@")
		}
		if g.cond != "" {
			to += "?"
		}
		out = append(out, string(g.typ)+" "+to)
	}
	slices.Sort(out)
	return out
}

func TestEvaluate(t *testing.T) {
	const alice = "user:alice@example.com"
	conditional := func(role string, members ...string) binding {
		b := bind(role, members...)
		b.Condition = &condition{Title: "working hours"}
		return b
	}
	for name, test := range map[string]struct {
		above        []binding
		bucket, weak *policy
		want         []string
		admin        bool
		escalates    bool
	}{
		"nothing":                          {},
		"read on the bucket":               {bucket: on(bind("roles/reader", alice)), want: []string{"CAN_READ bucket"}},
		"read from the project":            {above: []binding{bind("roles/reader", alice)}, want: []string{"CAN_READ bucket"}},
		"write":                            {bucket: on(bind("roles/writer", alice)), want: []string{"CAN_WRITE bucket"}},
		"a condition":                      {bucket: on(conditional("roles/reader", alice)), want: []string{"CAN_READ bucket?"}},
		"a condition and none":             {above: []binding{conditional("roles/reader", alice)}, bucket: on(bind("roles/reader", alice)), want: []string{"CAN_READ bucket"}},
		"may rewrite the bucket's policy":  {bucket: on(bind("roles/policy", alice)), want: []string{"CAN_READ bucket", "CAN_WRITE bucket"}},
		"may rewrite the project's policy": {above: []binding{bind("roles/iamAdmin", alice)}, want: []string{"CONTROLS account"}, escalates: true},
		"owner": {above: []binding{bind("roles/owner", alice)},
			want: []string{"CAN_ASSUME strong", "CAN_ASSUME weak", "CAN_READ bucket", "CONTROLS account"}, admin: true, escalates: true},
		"editor": {above: []binding{bind("roles/editor", alice)},
			want: []string{"CAN_ASSUME strong", "CAN_ASSUME weak", "CAN_READ bucket", "CAN_WRITE bucket", "CONTROLS account"}, escalates: true},
		"conditional owner": {above: []binding{conditional("roles/owner", alice)},
			want: []string{"CAN_ASSUME strong?", "CAN_ASSUME weak?", "CAN_READ bucket?", "CONTROLS account?"}},
		"act as one account":          {weak: on(bind("roles/actAs", alice)), want: []string{"CAN_ASSUME weak"}},
		"tokens of one account":       {weak: on(bind("roles/token", alice)), want: []string{"CAN_ASSUME weak"}},
		"sign as one account":         {weak: on(bind("roles/sign", alice)), want: []string{"CAN_ASSUME weak"}},
		"make a key":                  {weak: on(bind("roles/keys", alice)), want: []string{"CAN_ASSUME weak"}},
		"rewrite an account's policy": {weak: on(bind("roles/saAdmin", alice)), want: []string{"CAN_ASSUME weak"}},
		"an identity token only":      {weak: on(bind("roles/openid", alice))},
		"act as any account": {above: []binding{bind("roles/actAs", alice)},
			want: []string{"CAN_ASSUME strong", "CAN_ASSUME weak"}, escalates: true},
		"a role that reads no data": {above: []binding{bind("roles/secretViewer", alice)}},
		"a role that was not read":  {above: []binding{bind("roles/unknown", alice)}},
	} {
		above := test.above
		bucket := test.bucket
		if bucket == nil {
			bucket = on()
		}
		r := run(above, bucket, test.weak)
		if got := grantsOf(r, alice); !slices.Equal(got, test.want) {
			t.Errorf("%s: %q, want %q", name, got, test.want)
		}
		a := r.actors[alice]
		var admin, escalates bool
		if a != nil {
			admin, escalates = a.admin, a.escalates
		}
		if admin != test.admin || escalates != test.escalates {
			t.Errorf("%s: admin %v escalates %v", name, admin, escalates)
		}
		if name == "a role that was not read" && !a.unsure {
			t.Errorf("%s: not marked", name)
		}
	}
}

// Becoming an account that can do more is an escalation; becoming one that
// can not is not.
func TestEscalationThroughAnAccount(t *testing.T) {
	const alice = "user:alice@example.com"
	e := &evaluation{project: "demo-project", roles: testRoles,
		above: []binding{bind("roles/owner", "serviceAccount:"+strong)},
		targets: []target{
			{node: serviceAccountNode(strong), kind: tServiceAccount, email: strong, policy: on(bind("roles/token", "serviceAccount:"+weak))},
			{node: serviceAccountNode(weak), kind: tServiceAccount, email: weak, policy: on(bind("roles/token", alice))},
		}}
	r := e.evaluate()
	if !r.actors[alice].escalates {
		t.Error("two steps to an owner were not seen")
	}
	r = run(nil, on(), on(bind("roles/token", alice)))
	if r.actors[alice].escalates {
		t.Error("becoming a weak account is no escalation")
	}
}

func TestPublicAndConvenience(t *testing.T) {
	const bob = "user:bob@example.com"
	above := []binding{bind("roles/viewer", bob)}
	r := run(above, on(bind("roles/reader", "allUsers", "projectViewer:demo-project", "projectViewer:another-project")), nil)
	if o := r.public[store]; !o.read || o.write || o.readIf != "" {
		t.Errorf("public %+v", o)
	}
	if got := grantsOf(r, bob); !slices.Equal(got, []string{"CAN_READ bucket"}) {
		t.Errorf("who has the basic role: %q", got)
	}
	if got := grantsOf(r, "allUsers"); !slices.Equal(got, []string{"CAN_READ bucket"}) {
		t.Errorf("anyone: %q", got)
	}
	// Another project's viewers are not this project's.
	r = run(above, on(bind("roles/reader", "projectViewer:another-project")), nil)
	if got := grantsOf(r, bob); got != nil {
		t.Errorf("another project: %q", got)
	}
}

func TestManyStoresBecomeOneEdge(t *testing.T) {
	e := &evaluation{project: "demo-project", roles: testRoles, above: []binding{bind("roles/reader", "user:a@example.com")}}
	for i := range maxStoreEdges + 1 {
		e.targets = append(e.targets, target{node: model.ResourceID(model.NodeBucket, "gcp", string(rune('a'+i%26))+strings.Repeat("x", i/26)), kind: tBucket})
	}
	r := e.evaluate()
	if len(r.grants) != 1 || r.grants[0].allOf != model.NodeBucket || r.grants[0].to != "" {
		t.Errorf("%d grants, first %+v", len(r.grants), r.grants[0])
	}
}

func TestParseMember(t *testing.T) {
	const pool = "principal://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/demo-project.svc.id.goog/"
	const set = "principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/demo-project.svc.id.goog/"
	for member, want := range map[string]string{
		"allUsers":              "everyone",
		"allAuthenticatedUsers": "everyone",
		"user:A@Example.com":    "user a@example.com",
		"group:g@example.com":   "group g@example.com",
		"domain:Example.com":    "domain everyone at example.com",
		"serviceAccount:x@p.iam.gserviceaccount.com":                     "serviceAccount x@p.iam.gserviceaccount.com",
		"serviceAccount:service-1@gcp-sa-pubsub.iam.gserviceaccount.com": "serviceAgent service-1@gcp-sa-pubsub.iam.gserviceaccount.com",
		"serviceAccount:1@cloudservices.gserviceaccount.com":             "serviceAgent 1@cloudservices.gserviceaccount.com",
		"serviceAccount:p.svc.id.goog[ns/name]":                          "principal p.svc.id.goog system:serviceaccount:ns:name",
		"serviceAccount:p.svc.id.goog[ns/*]":                             "",
		"serviceAccount:p.svc.id.goog[n s/name]":                         "",
		pool + "subject/ns/shop/sa/api":                                  "principal demo-project.svc.id.goog system:serviceaccount:shop:api",
		set + "namespace/shop":                                           "principal demo-project.svc.id.goog system:serviceaccount:shop:*",
		set + "*":                                                        "principal demo-project.svc.id.goog system:serviceaccount:*:*",
		set + "namespace/*":                                              "principal external",
		pool + "subject/ns/*/sa/api":                                     "principal external",
		"principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/github/attribute.repository/o/r": "principal external",
		"principalSet://iam.googleapis.com/projects/1/locations/global/workloadIdentityPools/github/*":                        "principal external wide",
		"serviceAccount:app@billing-system.iam.gserviceaccount.com":                                                           "serviceAccount app@billing-system.iam.gserviceaccount.com",
		"serviceAccount:app@my-robot.iam.gserviceaccount.com":                                                                 "serviceAccount app@my-robot.iam.gserviceaccount.com",
		"serviceAccount:service-1@compute-system.iam.gserviceaccount.com":                                                     "serviceAgent service-1@compute-system.iam.gserviceaccount.com",
		"serviceAccount:service-1@serverless-robot-prod.iam.gserviceaccount.com":                                              "serviceAgent service-1@serverless-robot-prod.iam.gserviceaccount.com",
		"deleted:user:x@example.com?uid=1":                                                                                    "",
		"user:not an address":                                                                                                 "",
		"something:else":                                                                                                      "",
		"nonsense":                                                                                                            "",
	} {
		p, ok := parseMember(member, "demo-project", "1")
		got := ""
		switch {
		case !ok:
		case p.federated:
			got = p.kind + " external"
			if p.poolWide {
				got += " wide"
			}
		case p.subject != "":
			got = p.kind + " " + p.subject
		case p.kind == typeEveryone:
			got = p.kind
		default:
			got = p.kind + " " + p.label
		}
		if got != want {
			t.Errorf("%s: %q, want %q", member, got, want)
		}
	}
}

func TestManyStoresThatAreNotAll(t *testing.T) {
	const ann = "user:a@example.com"
	e := &evaluation{project: "demo-project", roles: testRoles}
	for i := range maxStoreEdges + 2 {
		b := target{node: fmt.Sprintf("bucket:gcp:b%d", i), kind: tBucket}
		if i > 0 {
			b.policy = on(bind("roles/reader", ann))
		}
		e.targets = append(e.targets, b)
	}
	if r := e.evaluate(); len(r.grants) != maxStoreEdges+1 || r.grants[0].allOf != "" {
		t.Errorf("one bucket is out of reach: %d grants, first %+v", len(r.grants), r.grants[0])
	}
	// All in reach, one of them on a condition: the one edge is no surer than that.
	limited := bind("roles/reader", ann)
	limited.Condition = &condition{Title: "working hours"}
	e.targets[0].policy = on(limited)
	if r := e.evaluate(); len(r.grants) != 1 || r.grants[0].cond == "" {
		t.Errorf("one bucket has a condition: %d grants, first %+v", len(r.grants), r.grants[0])
	}
	// Buckets and secrets are two edges to the project.
	e = &evaluation{project: "demo-project", above: []binding{bind("roles/both", ann)},
		roles: map[string][]string{"roles/both": {"storage.objects.get", "secretmanager.versions.access"}}}
	for i := range maxStoreEdges + 1 {
		e.targets = append(e.targets, target{node: fmt.Sprintf("bucket:gcp:b%d", i), kind: tBucket}, target{node: fmt.Sprintf("secret_store:gcp:s%d", i), kind: tSecret})
	}
	r := e.evaluate()
	types := map[model.NodeType]bool{}
	for _, g := range r.grants {
		types[g.allOf] = g.to == ""
	}
	if len(r.grants) != 2 || !types[model.NodeBucket] || !types[model.NodeSecretStore] {
		t.Errorf("%d grants, %v", len(r.grants), types)
	}
}
