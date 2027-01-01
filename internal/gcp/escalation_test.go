package gcp

// Who can get more than they have, and what is not known about it.

import (
	"slices"
	"strconv"
	"testing"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	storeAdmin = "serviceAccount:keeper@demo-project.iam.gserviceaccount.com"
	person     = "user:alice@example.com"
)

// The right to change a store's policy, held on the project, reaches every
// store. It is not counted as an escalation: it gives no control of the project.
func TestPolicyRightsFromTheProject(t *testing.T) {
	roles := map[string][]string{
		"roles/cloudkms.admin": {"cloudkms.cryptoKeys.setIamPolicy"},
		"roles/custom":         {"storage.buckets.setIamPolicy", "secretmanager.secrets.setIamPolicy"},
	}
	e := &evaluation{project: "demo-project", roles: roles,
		above:   []binding{bind("roles/cloudkms.admin", storeAdmin), bind("roles/custom", person)},
		targets: []target{{node: "key", kind: tKey}, {node: "bucket", kind: tBucket}, {node: "secret", kind: tSecret}}}
	r := e.evaluate()
	for member, want := range map[string][]string{
		storeAdmin: {"CAN_READ key", "CAN_WRITE key"},
		person:     {"CAN_READ bucket", "CAN_READ secret", "CAN_WRITE bucket", "CAN_WRITE secret"},
	} {
		var got []string
		for _, g := range r.grants {
			if g.from == member {
				got = append(got, string(g.typ)+" "+g.to)
			}
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", member, got, want)
		}
		if r.actors[member].escalates {
			t.Errorf("%s: counted as an escalation", member)
		}
	}
}

// "No" needs every way to be known.
func TestEscalationNotKnown(t *testing.T) {
	const bob = "serviceAccount:" + weak
	conditional := bind("roles/token", person)
	conditional.Condition = &condition{Title: "until friday"}
	strongTarget := func(p *policy) target {
		return target{node: serviceAccountNode(strong), kind: tServiceAccount, email: strong, policy: p}
	}
	owner := []binding{bind("roles/owner", "serviceAccount:"+strong)}
	for name, test := range map[string]struct {
		above            []binding
		targets          []target
		member           string
		escalates, might bool
	}{
		"nothing":        {owner, []target{strongTarget(on())}, person, false, false},
		"on a condition": {owner, []target{strongTarget(on(conditional))}, person, false, true},
		"two steps, one on a condition": {owner, []target{strongTarget(on(bind("roles/token", bob))),
			{node: serviceAccountNode(weak), kind: tServiceAccount, email: weak, policy: on(conditional)}}, person, false, true},
		"a permission on a condition": {[]binding{conditional}, []target{strongTarget(on())}, person, false, true},
		"who may act as the owner was not read": {append([]binding{bind("roles/secretViewer", person)}, owner...),
			[]target{strongTarget(nil)}, person, false, true},
		"the owner was not listed": {append([]binding{bind("roles/secretViewer", person)}, owner...), nil, person, false, true},
		"a weak account's policy was not read": {[]binding{bind("roles/secretViewer", person)},
			[]target{strongTarget(nil)}, person, false, false},
		"what the account may do was not read": {[]binding{bind("roles/unknown", "serviceAccount:"+strong)},
			[]target{strongTarget(on(bind("roles/token", person)))}, person, false, true},
	} {
		e := &evaluation{project: "demo-project", roles: testRoles, above: test.above, targets: test.targets}
		e.known = []principal{mustMember(person)}
		r := e.evaluate()
		a := r.actors[test.member]
		if a.escalates != test.escalates || !a.escalates && a.might != test.might {
			t.Errorf("%s: escalates %v, might %v", name, a.escalates, a.might)
		}
	}
}

func mustMember(m string) principal {
	p, ok := parseMember(m, "demo-project", "")
	if !ok {
		panic(m)
	}
	return p
}

// A Kubernetes account that is trusted by a strong account escalates.
func TestEscalationThroughTrust(t *testing.T) {
	const pod = "serviceAccount:demo-project.svc.id.goog[shop/api]"
	e := &evaluation{project: "demo-project", roles: testRoles,
		above:   []binding{bind("roles/owner", "serviceAccount:"+strong), bind("roles/secretViewer", pod)},
		targets: []target{{node: serviceAccountNode(strong), kind: tServiceAccount, email: strong, policy: on(bind("roles/token", pod))}}}
	if r := e.evaluate(); !r.actors[pod].escalates {
		t.Error("the trusted account does not escalate")
	}
}

func TestAdministratorsAreNotAlsoEscalating(t *testing.T) {
	g := scanFake(t, NewFake(t))
	g.has("identity:gcp:user:owner@example.com", map[string]any{model.PropAdmin: true, model.PropEscalates: false})
	g.has(saNode+defaultAccount, map[string]any{model.PropAdmin: false, model.PropEscalates: true})

	// An identity that only may change who can do what, without the policies
	// above: whether it is an administrator is not known, that it escalates is.
	f := NewFake(t)
	f.Set("POST "+crmBase+"organizations/333344445555:getIamPolicy", 403, denied)
	g = scanFake(t, f)
	g.has(saNode+defaultAccount, map[string]any{model.PropAdmin: nil, model.PropEscalates: true})

	// A machine whose scopes leave nothing to escalate with is known not to.
	limited := saNode + defaultAccount + "#scopes=devstorage.read_only"
	scanFake(t, NewFake(t)).has(limited, map[string]any{model.PropEscalates: false, model.PropAdmin: false})
}

// One edge for all stores of a type is drawn only when every node of the type
// is one of them.
func TestAllOfOnlyForAll(t *testing.T) {
	roles := map[string][]string{"roles/reader": {"bigquery.tables.getData"}}
	e := &evaluation{project: "demo-project", roles: roles, above: []binding{bind("roles/reader", person)}}
	for i := range maxStoreEdges + 1 {
		e.targets = append(e.targets, target{node: "dataset" + strconv.Itoa(i), kind: tDataset})
	}
	r := e.evaluate()
	edges := collapse(r.grantsFrom(person), r.stores)
	if len(edges) != 1 || edges[0].allOf != model.NodeDatabase || edges[0].to != "" {
		t.Errorf("all datasets: %d edges", len(edges))
	}
	// A Cloud SQL instance that is not read is a DATABASE too.
	e.targets = append(e.targets, target{node: "sql", kind: tSQL})
	r = e.evaluate()
	edges = collapse(r.grantsFrom(person), r.stores)
	if len(edges) != maxStoreEdges+1 || slices.ContainsFunc(edges, func(g grant) bool { return g.allOf != "" || g.to == "sql" }) {
		t.Errorf("with a database that is not read: %d edges", len(edges))
	}
}

// A token with narrow scopes reaches only some of the stores of a type, so the
// one edge for all of them is not its own.
func TestLimitedIdentityAndAllOf(t *testing.T) {
	const account = "serviceAccount:" + weak
	roles := map[string][]string{"roles/reader": {"bigquery.tables.getData", "cloudsql.instances.export"}}
	e := &evaluation{project: "demo-project", roles: roles, above: []binding{bind("roles/reader", account)}}
	for i := range maxStoreEdges + 1 {
		e.targets = append(e.targets, target{node: "dataset" + strconv.Itoa(i), kind: tDataset})
	}
	e.targets = append(e.targets, target{node: "sql", kind: tSQL})
	r := e.evaluate()
	if len(r.grantsFrom(account)) != 1 {
		t.Fatalf("the whole account has %d grants", len(r.grantsFrom(account)))
	}
	for scope, want := range map[string]int{"bigquery": maxStoreEdges + 1, "sqlservice.admin": 1} {
		s := &scan{b: model.NewBuilder()}
		s.judgeLimited(r, limitedAccount{node: "limited", scopes: []string{scope}}, r.actors[account], true)
		edges := s.b.Edges()
		if len(edges) != want || slices.ContainsFunc(edges, func(edge model.Edge) bool { return model.String(edge.Properties, model.PropAllOf) != "" }) {
			t.Errorf("%s: %d edges, want %d single ones", scope, len(edges), want)
		}
	}
}

// The identity of a machine with narrow scopes is not known to be unable to
// escalate while a way from it hangs on a condition, or the scopes let the
// machine get a token without them.
func TestLimitedIdentityNotKnown(t *testing.T) {
	const account = "serviceAccount:" + weak
	roles := map[string][]string{
		"roles/owner": {"resourcemanager.projects.setIamPolicy"},
		"roles/token": {"iam.serviceAccounts.getAccessToken"},
		"roles/actAs": {"iam.serviceAccounts.actAs"},
		"roles/vm":    {"compute.instances.create"},
		"roles/plain": {"storage.objects.get"},
		"roles/build": {"cloudbuild.builds.create"},
	}
	conditional := bind("roles/token", account)
	conditional.Condition = &condition{Title: "until friday"}
	for name, test := range map[string]struct {
		above  []binding
		onSA   *policy
		scopes string
		known  bool
	}{
		"nothing":              {[]binding{bind("roles/plain", account)}, on(), "iam", true},
		"a way on a condition": {[]binding{bind("roles/plain", account)}, on(conditional), "iam", false},
		"a way on a condition beside one the scopes hide": {[]binding{bind("roles/build", account)}, on(conditional), "iam", false},
		"a way out of the scopes":                         {[]binding{bind("roles/vm", account), bind("roles/actAs", account)}, on(), "compute", false},
	} {
		e := &evaluation{project: "demo-project", roles: roles,
			above: append([]binding{bind("roles/owner", "serviceAccount:"+strong)}, test.above...),
			targets: []target{{node: serviceAccountNode(strong), kind: tServiceAccount, email: strong, policy: test.onSA},
				{node: serviceAccountNode(weak), kind: tServiceAccount, email: weak, policy: on()}}}
		e.known = []principal{mustMember(account)}
		r := e.evaluate()
		s := &scan{b: model.NewBuilder()}
		s.b.Add(model.Node{ID: "limited", Type: model.NodeIdentity})
		s.judgeLimited(r, limitedAccount{node: "limited", scopes: []string{test.scopes}}, r.actors[account], true)
		n, _ := s.b.Node("limited")
		got, known := model.KnownBool(n.Properties, model.PropEscalates)
		if got || known != test.known {
			t.Errorf("%s: escalates %v, known %v", name, got, known)
		}
	}
}
