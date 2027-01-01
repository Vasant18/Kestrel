package gcp

// Disks, snapshots and images, and the data services.

import (
	"context"
	"net/url"
	"slices"
	"sync"

	"github.com/Vasant18/Kestrel/internal/model"
)

type encryptionKey struct {
	KMSKey string `json:"kmsKeyName"`
}

// diskCopy is a disk, a snapshot or an image.
type diskCopy struct {
	Name        string         `json:"name"`
	SelfLink    string         `json:"selfLink"`
	Zone        string         `json:"zone"`
	Region      string         `json:"region"`
	Created     string         `json:"creationTimestamp"`
	DiskKey     *encryptionKey `json:"diskEncryptionKey"`
	SnapshotKey *encryptionKey `json:"snapshotEncryptionKey"`
	ImageKey    *encryptionKey `json:"imageEncryptionKey"`

	policy *policy
}

func (d *diskCopy) customerKey() bool {
	for _, k := range []*encryptionKey{d.DiskKey, d.SnapshotKey, d.ImageKey} {
		if k != nil && k.KMSKey != "" {
			return true
		}
	}
	return false
}

type storageInventory struct {
	disks, snapshots, images []diskCopy
}

func (s *scan) readDisks(ctx context.Context) {
	st := &s.inv.storage
	var wg sync.WaitGroup
	wg.Go(func() {
		found, err := aggregated[diskCopy](ctx, s, "compute.disks.list", s.id, "/aggregated/disks", "disks")
		s.miss("compute.disks.list", "projects", s.id, err)
		st.disks = found
	})
	for _, kind := range []struct {
		name string
		out  *[]diskCopy
	}{{"snapshots", &st.snapshots}, {"images", &st.images}} {
		wg.Go(func() {
			op := "compute." + kind.name
			found, err := list[diskCopy](ctx, s.c, op+".list", computeHost, computeBase(s.id)+"/global/"+kind.name, nil, "items")
			s.miss(op+".list", "projects", s.id, err)
			detail(ctx, s, kind.name, ptrs(found), func(ctx context.Context, d *diskCopy) {
				var p policy
				err := s.c.getJSON(ctx, op+".getIamPolicy", computeHost,
					computeBase(s.id)+"/global/"+kind.name+"/"+url.PathEscape(d.Name)+"/getIamPolicy", nil, &p)
				s.miss(op+".getIamPolicy", kind.name, d.Name, err)
				if err == nil {
					d.policy = &p
				}
			})
			*kind.out = found
		})
	}
	wg.Wait()
}

// anyone reports whether a policy names everyone on the internet.
func anyone(p *policy) bool {
	return slices.ContainsFunc(p.Bindings, func(b binding) bool {
		return slices.Contains(b.Members, "allUsers") || slices.Contains(b.Members, "allAuthenticatedUsers")
	})
}

func (s *scan) addDisks() {
	for _, kind := range []struct {
		t      model.NodeType
		native string
		list   []diskCopy
	}{
		{model.NodeDisk, "compute.googleapis.com/Disk", s.inv.storage.disks},
		{model.NodeSnapshot, "compute.googleapis.com/Snapshot", s.inv.storage.snapshots},
		{model.NodeSnapshot, "compute.googleapis.com/Image", s.inv.storage.images},
	} {
		for i := range kind.list {
			d := &kind.list[i]
			// Google always encrypts what is stored.
			props := map[string]any{model.PropEncrypted: true, model.PropCustomerKey: d.customerKey()}
			created(props, d.Created)
			if d.policy != nil {
				props[model.PropPublic] = anyone(d.policy)
			}
			region := last(d.Region)
			if d.Zone != "" {
				region = regionOf(last(d.Zone))
			}
			s.add(kind.t, computeName(d.SelfLink), d.Name, kind.native, region, props)
		}
	}
}
