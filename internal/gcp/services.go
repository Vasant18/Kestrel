package gcp

// Artifact Registry, Secret Manager, Cloud KMS and Pub/Sub. Each is a list and
// the policy of everything on it.

import (
	"context"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	nativeKey           = "cloudkms.googleapis.com/CryptoKey"
	nativeAsymmetricKey = "cloudkms.googleapis.com/AsymmetricKey"
	nativeTopic         = "pubsub.googleapis.com/Topic"
	nativeSubscription  = "pubsub.googleapis.com/Subscription"
	nativePush          = "pubsub.googleapis.com/PushSubscription"
)

type repository struct {
	Name     string            `json:"name"`
	Format   string            `json:"format"`
	Created  string            `json:"createTime"`
	KMSKey   string            `json:"kmsKeyName"`
	Labels   map[string]string `json:"labels"`
	Scanning struct {
		State string `json:"enablementState"`
	} `json:"vulnerabilityScanningConfig"`

	policy *policy
}

type managedEncryption struct {
	KMSKey string `json:"kmsKeyName"`
}

// secret is what Secret Manager says about a secret. Its value is never asked
// for.
type secret struct {
	Name     string            `json:"name"`
	Created  string            `json:"createTime"`
	Expires  string            `json:"expireTime"`
	Labels   map[string]string `json:"labels"`
	Rotation *struct {
		Period string `json:"rotationPeriod"`
		Next   string `json:"nextRotationTime"`
	} `json:"rotation"`
	Replication struct {
		Automatic *struct {
			Key *managedEncryption `json:"customerManagedEncryption"`
		} `json:"automatic"`
		UserManaged *struct {
			Replicas []struct {
				Key *managedEncryption `json:"customerManagedEncryption"`
			} `json:"replicas"`
		} `json:"userManaged"`
	} `json:"replication"`

	policy *policy
}

type cryptoKey struct {
	Name     string            `json:"name"`
	Purpose  string            `json:"purpose"`
	Period   string            `json:"rotationPeriod"` // "7776000s"
	Created  string            `json:"createTime"`
	Labels   map[string]string `json:"labels"`
	Template struct {
		Protection string `json:"protectionLevel"`
	} `json:"versionTemplate"`

	policy *policy
}

type topic struct {
	Name   string            `json:"name"`
	KMSKey string            `json:"kmsKeyName"`
	Labels map[string]string `json:"labels"`

	policy *policy
}

type subscription struct {
	Name   string            `json:"name"`
	Labels map[string]string `json:"labels"`
	Push   struct {
		Endpoint string `json:"pushEndpoint"`
		OIDC     *struct {
			Account string `json:"serviceAccountEmail"`
		} `json:"oidcToken"`
	} `json:"pushConfig"`

	policy *policy
}

type pubsubInventory struct {
	topics        []topic
	subscriptions []subscription
}

// perLocation lists something in every location of a service.
func perLocation[T any](ctx context.Context, s *scan, permission, op, host, path, field string, locations []string) []T {
	found := make([][]T, len(locations))
	order := make([]int, len(locations))
	for i := range order {
		order[i] = i
	}
	detail(ctx, s, "locations", order, func(ctx context.Context, i int) {
		items, err := list[T](ctx, s.c, op, host, strings.Replace(path, "{location}", url.PathEscape(locations[i]), 1), nil, field)
		s.miss(permission, "locations", locations[i], err)
		found[i] = items
	})
	return slices.Concat(found...)
}

func (s *scan) readRegistries(ctx context.Context) {
	const host = "artifactregistry.googleapis.com"
	base := "/v1/projects/" + escaped(s.id) + "/locations"
	locations, err := s.locations(ctx, "artifactregistry.locations.list", host, base)
	s.miss("artifactregistry.locations.list", "projects", s.id, err)
	s.inv.registry = perLocation[repository](ctx, s, "artifactregistry.repositories.list", "artifactregistry.repositories.list",
		host, base+"/{location}/repositories", "repositories", locations)
	detail(ctx, s, "repositories", ptrs(s.inv.registry), func(ctx context.Context, r *repository) {
		p, err := s.policyOf(ctx, "artifactregistry.repositories.getIamPolicy", host, "/v1/"+escaped(r.Name)+":getIamPolicy")
		s.miss("artifactregistry.repositories.getIamPolicy", "repositories", last(r.Name), err)
		r.policy = p
	})
}

func (s *scan) readSecrets(ctx context.Context) {
	const host = "secretmanager.googleapis.com"
	found, err := list[secret](ctx, s.c, "secrets.list", host, "/v1/projects/"+escaped(s.id)+"/secrets", nil, "secrets")
	s.miss("secretmanager.secrets.list", "projects", s.id, err)
	s.inv.secrets = found
	detail(ctx, s, "secrets", ptrs(found), func(ctx context.Context, v *secret) {
		p, err := s.policyOf(ctx, "secrets.getIamPolicy", host, "/v1/"+escaped(v.Name)+":getIamPolicy")
		s.miss("secretmanager.secrets.getIamPolicy", "secrets", last(v.Name), err)
		v.policy = p
	})
}

func (s *scan) readKeys(ctx context.Context) {
	const host = "cloudkms.googleapis.com"
	base := "/v1/projects/" + escaped(s.id) + "/locations"
	locations, err := s.locations(ctx, "kms.locations.list", host, base)
	s.miss("cloudkms.locations.list", "projects", s.id, err)
	rings := perLocation[struct {
		Name string `json:"name"`
	}](ctx, s, "cloudkms.keyRings.list", "kms.keyRings.list", host, base+"/{location}/keyRings", "keyRings", locations)
	found := make([][]cryptoKey, len(rings))
	order := make([]int, len(rings))
	for i := range order {
		order[i] = i
	}
	detail(ctx, s, "key rings", order, func(ctx context.Context, i int) {
		keys, err := list[cryptoKey](ctx, s.c, "kms.cryptoKeys.list", host, "/v1/"+escaped(rings[i].Name)+"/cryptoKeys", nil, "cryptoKeys")
		s.miss("cloudkms.cryptoKeys.list", "key rings", last(rings[i].Name), err)
		found[i] = keys
	})
	s.inv.keys = slices.Concat(found...)
	detail(ctx, s, "keys", ptrs(s.inv.keys), func(ctx context.Context, k *cryptoKey) {
		p, err := s.policyOf(ctx, "kms.cryptoKeys.getIamPolicy", host, "/v1/"+escaped(k.Name)+":getIamPolicy")
		s.miss("cloudkms.cryptoKeys.getIamPolicy", "keys", last(k.Name), err)
		k.policy = p
	})
}

func (s *scan) readPubSub(ctx context.Context) {
	const host = "pubsub.googleapis.com"
	base := "/v1/projects/" + escaped(s.id)
	var wg sync.WaitGroup
	wg.Go(func() {
		found, err := list[topic](ctx, s.c, "pubsub.topics.list", host, base+"/topics", nil, "topics")
		s.miss("pubsub.topics.list", "projects", s.id, err)
		s.inv.pubsub.topics = found
		detail(ctx, s, "topics", ptrs(found), func(ctx context.Context, t *topic) {
			p, err := s.policyOf(ctx, "pubsub.topics.getIamPolicy", host, "/v1/"+escaped(t.Name)+":getIamPolicy")
			s.miss("pubsub.topics.getIamPolicy", "topics", last(t.Name), err)
			t.policy = p
		})
	})
	wg.Go(func() {
		found, err := list[subscription](ctx, s.c, "pubsub.subscriptions.list", host, base+"/subscriptions", nil, "subscriptions")
		s.miss("pubsub.subscriptions.list", "projects", s.id, err)
		s.inv.pubsub.subscriptions = found
		detail(ctx, s, "subscriptions", ptrs(found), func(ctx context.Context, v *subscription) {
			p, err := s.policyOf(ctx, "pubsub.subscriptions.getIamPolicy", host, "/v1/"+escaped(v.Name)+":getIamPolicy")
			s.miss("pubsub.subscriptions.getIamPolicy", "subscriptions", last(v.Name), err)
			v.policy = p
		})
	})
	wg.Wait()
}

func (s *scan) addServices() {
	for _, r := range s.inv.registry {
		props := map[string]any{
			model.PropEncrypted: true, model.PropCustomerKey: r.KMSKey != "", model.PropTags: tags(r.Labels),
		}
		switch r.Scanning.State {
		case "SCANNING_ACTIVE":
			props[model.PropGCPVulnScanning] = true
		case "SCANNING_DISABLED":
			props[model.PropGCPVulnScanning] = false
		}
		created(props, r.Created)
		id := s.add(model.NodeRegistry, "//artifactregistry.googleapis.com/"+r.Name, last(r.Name),
			"artifactregistry.googleapis.com/Repository", after(r.Name, "locations"), props)
		s.resource(id, tRepository, r.policy)
	}
	for _, v := range s.inv.secrets {
		s.addSecretStore(&v)
	}
	for _, k := range s.inv.keys {
		s.addKey(&k)
	}
	for _, t := range s.inv.pubsub.topics {
		id := s.add(model.NodeQueue, "//pubsub.googleapis.com/"+t.Name, last(t.Name), nativeTopic, "", map[string]any{
			model.PropEncrypted: true, model.PropCustomerKey: t.KMSKey != "", model.PropTags: tags(t.Labels),
		})
		s.resource(id, tTopic, t.policy)
	}
	for _, v := range s.inv.pubsub.subscriptions {
		props := map[string]any{model.PropEncrypted: true, model.PropTags: tags(v.Labels)}
		native := nativeSubscription
		if v.Push.Endpoint != "" {
			native = nativePush
			props[model.PropGCPPushHTTPS] = strings.HasPrefix(v.Push.Endpoint, "https://")
			props[model.PropGCPPushAuth] = v.Push.OIDC != nil && v.Push.OIDC.Account != ""
		}
		id := s.add(model.NodeQueue, "//pubsub.googleapis.com/"+v.Name, last(v.Name), native, "", props)
		s.resource(id, tSubscription, v.policy)
	}
}

func (s *scan) addSecretStore(v *secret) {
	customer := false
	if a := v.Replication.Automatic; a != nil {
		customer = a.Key != nil && a.Key.KMSKey != ""
	}
	if u := v.Replication.UserManaged; u != nil && len(u.Replicas) > 0 {
		customer = !slices.ContainsFunc(u.Replicas, func(r struct {
			Key *managedEncryption `json:"customerManagedEncryption"`
		}) bool {
			return r.Key == nil || r.Key.KMSKey == ""
		})
	}
	props := map[string]any{
		model.PropEncrypted: true, model.PropCustomerKey: customer, model.PropTags: tags(v.Labels),
		model.PropRotation: v.Rotation != nil && (v.Rotation.Period != "" || v.Rotation.Next != ""),
	}
	created(props, v.Created)
	if t, err := time.Parse(time.RFC3339, v.Expires); err == nil {
		props[model.PropExpiresAt] = model.FormatTime(t)
	}
	id := s.add(model.NodeSecretStore, "//secretmanager.googleapis.com/"+v.Name, last(v.Name), "secretmanager.googleapis.com/Secret", "", props)
	s.resource(id, tSecret, v.policy)
}

func (s *scan) addKey(k *cryptoKey) {
	native := nativeKey
	// Only symmetric keys can be rotated by schedule.
	if k.Purpose != "ENCRYPT_DECRYPT" {
		native = nativeAsymmetricKey
	}
	seconds, err := strconv.ParseInt(strings.TrimSuffix(k.Period, "s"), 10, 64)
	props := map[string]any{model.PropRotation: err == nil && seconds > 0, model.PropTags: tags(k.Labels)}
	if err == nil && seconds > 0 {
		props[model.PropGCPRotationDays] = int(seconds / 86400)
	}
	if k.Template.Protection != "" {
		props[model.PropEngine] = strings.ToLower(model.Short(k.Template.Protection, 40))
	}
	created(props, k.Created)
	id := s.add(model.NodeKey, "//cloudkms.googleapis.com/"+k.Name, last(k.Name), native, after(k.Name, "locations"), props)
	s.resource(id, tKey, k.policy)
}
