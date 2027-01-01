package gcp

// Cloud Storage buckets, and the sample of what is in them.

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/Vasant18/Kestrel/internal/datascan"
	"github.com/Vasant18/Kestrel/internal/fetch"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	storageHost  = "storage.googleapis.com"
	bucketNative = "storage.googleapis.com/Bucket"
)

var bucketName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$`)

type bucket struct {
	Name     string `json:"name"`
	Location string `json:"location"`
	Created  string `json:"timeCreated"`
	IAM      struct {
		PublicAccessPrevention string `json:"publicAccessPrevention"`
		Uniform                struct {
			Enabled bool `json:"enabled"`
		} `json:"uniformBucketLevelAccess"`
	} `json:"iamConfiguration"`
	Versioning struct {
		Enabled bool `json:"enabled"`
	} `json:"versioning"`
	Logging *struct {
		LogBucket string `json:"logBucket"`
	} `json:"logging"`
	Encryption struct {
		KMSKey string `json:"defaultKmsKeyName"`
	} `json:"encryption"`
	SoftDelete struct {
		Seconds string `json:"retentionDurationSeconds"`
	} `json:"softDeletePolicy"`
	Labels     map[string]string `json:"labels"`
	ACL        []aclEntry        `json:"acl"`
	DefaultACL []aclEntry        `json:"defaultObjectAcl"`

	policy *policy
}

type aclEntry struct {
	Entity string `json:"entity"`
	Role   string `json:"role"`
}

func bucketID(name string) string {
	return model.ResourceID(model.NodeBucket, model.SourceGCP, "//storage.googleapis.com/projects/_/buckets/"+name)
}

// bucketStub names a bucket that the project does not list.
func (s *scan) bucketStub(name string) string {
	id := bucketID(name)
	s.b.Add(model.Node{ID: id, Type: model.NodeBucket, Label: name, Properties: map[string]any{
		model.PropStub: true, model.PropProvider: model.SourceGCP,
	}})
	return id
}

func (s *scan) readBuckets(ctx context.Context) {
	found, err := list[bucket](ctx, s.c, "storage.buckets.list", storageHost, "/storage/v1/b",
		url.Values{"project": {s.id}, "projection": {"full"}, "maxResults": {"200"}}, "items")
	s.miss("storage.buckets.list", "projects", s.id, err)
	detail(ctx, s, "buckets", ptrs(found), func(ctx context.Context, b *bucket) {
		if !bucketName.MatchString(b.Name) {
			return
		}
		var p policy
		err := s.c.getJSON(ctx, "storage.buckets.getIamPolicy", storageHost, "/storage/v1/b/"+b.Name+"/iam",
			url.Values{"optionsRequestedPolicyVersion": {"3"}}, &p)
		s.miss("storage.buckets.getIamPolicy", "buckets", b.Name, err)
		if err == nil {
			b.policy = &p
		}
	})
	s.inv.buckets = found
}

// aclOpen reports what the old object permissions open to anyone: the bucket's
// list opens its names and writing, the default list of new objects opens
// reading. They have no effect with uniform access.
func (b *bucket) aclOpen() (read, write, list bool) {
	if b.IAM.Uniform.Enabled {
		return false, false, false
	}
	anyone := func(e aclEntry) bool { return e.Entity == "allUsers" || e.Entity == "allAuthenticatedUsers" }
	for _, e := range b.ACL {
		if anyone(e) {
			list = true
			write = write || e.Role == "WRITER" || e.Role == "OWNER"
		}
	}
	return slices.ContainsFunc(b.DefaultACL, anyone), write, list
}

func (s *scan) addBuckets(ctx context.Context) {
	var names []string
	for i := range s.inv.buckets {
		b := &s.inv.buckets[i]
		if !bucketName.MatchString(b.Name) {
			s.gaps.Say("a bucket with an unusual name was left out")
			continue
		}
		prevented := b.IAM.PublicAccessPrevention == "enforced"
		days, _ := strconv.Atoi(b.SoftDelete.Seconds)
		props := map[string]any{
			model.PropEncrypted:         true,
			model.PropCustomerKey:       b.Encryption.KMSKey != "",
			model.PropVersioned:         b.Versioning.Enabled,
			model.PropLogging:           b.Logging != nil && b.Logging.LogBucket != "",
			model.PropGCPUniformAccess:  b.IAM.Uniform.Enabled,
			model.PropPublicAccessBlock: prevented,
			model.PropGCPSoftDelete:     days > 0,
			model.PropTags:              tags(b.Labels),
		}
		created(props, b.Created)
		id := s.add(model.NodeBucket, "//storage.googleapis.com/projects/_/buckets/"+b.Name, b.Name, bucketNative, b.Location, props)
		s.resource(id, tBucket, b.policy)
		names = append(names, b.Name)
	}
	if s.o.SampleData {
		s.sample(ctx, names)
	}
}

// openBuckets settles which buckets anyone can use, from their policy and their
// old permissions. That nobody can takes a policy whose every role for anyone
// was read.
func (s *scan) openBuckets(r *result) {
	for i := range s.inv.buckets {
		b := &s.inv.buckets[i]
		id := bucketID(b.Name)
		if _, ok := s.b.Node(id); !ok {
			continue
		}
		if b.IAM.PublicAccessPrevention == "enforced" {
			s.b.Set(id, model.PropPublic, false)
			s.b.Set(id, model.PropGCPPublicWrite, false)
			s.notExposed(id, "public access prevention is enforced")
			continue
		}
		o := r.public[id]
		read, write, list := b.aclOpen()
		var allows []string
		cond, free := "", false
		way := func(on bool, what, c string) {
			if on {
				allows = append(allows, what)
				cond = cmp.Or(cond, c)
				free = free || c == ""
			}
		}
		listIf, listed := o.other[allowsList]
		way(read || o.read, "read its objects", iff(read, "", o.readIf))
		way(write || o.write, "change them", iff(write, "", o.writeIf))
		way(list || listed, allowsList, iff(list, "", listIf))
		if free {
			cond = ""
		}
		known := b.policy != nil && !r.blind[id]
		switch {
		case len(allows) > 0:
			s.b.Set(id, model.PropPublic, true)
			if write || o.write || known {
				s.b.Set(id, model.PropGCPPublicWrite, write || o.write)
			}
			s.expose(id, []string{"tcp/443"}, "anyone may "+strings.Join(allows, " and "), cond)
		case known:
			s.b.Set(id, model.PropPublic, false)
			s.b.Set(id, model.PropGCPPublicWrite, false)
			s.notExposed(id, "nothing lets anyone in without signing in")
		}
	}
}

func iff(yes bool, a, b string) string {
	if yes {
		return a
	}
	return b
}

type object struct {
	Name     string `json:"name"`
	Size     string `json:"size"`
	Type     string `json:"contentType"`
	Encoding string `json:"contentEncoding"`
}

var errEnough = errors.New("enough names")

func (s *scan) listObjects(ctx context.Context, bucket string) ([]datascan.Object, error) {
	var out []datascan.Object
	err := pages(ctx, s.c, "storage.objects.list", storageHost, "/storage/v1/b/"+bucket+"/o",
		url.Values{"maxResults": {"1000"}, "fields": {"items(name,size,contentType,contentEncoding),nextPageToken"}},
		func(page map[string]json.RawMessage) error {
			var items []object
			if raw, ok := page["items"]; ok {
				if err := decode("storage.objects.list", raw, &items); err != nil {
					return err
				}
			}
			for _, o := range items {
				size, _ := strconv.ParseInt(o.Size, 10, 64)
				kind := o.Type
				// A compressed object is unpacked as it is sent, and a range is
				// then not honoured.
				if o.Encoding == "gzip" {
					kind = "application/gzip"
					o.Name += ".gz"
				}
				out = append(out, datascan.Object{Name: o.Name, Size: size, Type: kind})
			}
			if len(out) >= datascan.MaxListed {
				return errEnough
			}
			return nil
		})
	if errors.Is(err, errEnough) {
		err = nil
	}
	return out, err
}

func (s *scan) readObject(bucket string) datascan.Read {
	return func(ctx context.Context, name string, n int) ([]byte, error) {
		header := http.Header{"Range": {fmt.Sprintf("bytes=0-%d", n-1)}}
		return s.c.send(ctx, "storage.objects.get", http.MethodGet, storageHost, "/storage/v1/b/"+bucket+"/o/"+url.PathEscape(name),
			url.Values{"alt": {"media"}}, nil, header)
	}
}

// sample looks for personal data and secrets in some objects of every bucket.
func (s *scan) sample(ctx context.Context, buckets []string) {
	var mu sync.Mutex
	results := map[string]datascan.Result{}
	fetch.Each(ctx, atOnce/2, buckets, func(ctx context.Context, name string) {
		listed, err := s.listObjects(ctx, name)
		s.miss("storage.objects.list", "buckets", name, err)
		r := datascan.Result{Failed: 1}
		if err == nil {
			r = datascan.Sample(ctx, listed, s.readObject(name))
			s.miss("storage.objects.get", "buckets", name, r.Err)
		}
		mu.Lock()
		defer mu.Unlock()
		results[name] = r
	})
	for _, name := range buckets {
		if r, ok := results[name]; ok {
			r.Add(s.b, bucketID(name))
		}
	}
}
