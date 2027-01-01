package collector

import (
	"encoding/json"
	"regexp"
	"strings"
)

// A cloud gives a machine its identity through its metadata service. Some of it
// is also written where the files of the machine can be read, and only that is
// used: a host scan makes no request.

var (
	ec2Instance = regexp.MustCompile(`^i-([0-9a-f]{8}|[0-9a-f]{17})$`)
	azureVM     = regexp.MustCompile(`^/subscriptions/[0-9a-f-]{36}/resourcegroups/[^/\s]+/providers/microsoft\.compute/(virtualmachines|virtualmachinescalesets/[^/\s]+/virtualmachines)/[^/\s]+$`)
	// name.c.project.internal, or name.zone.c.project.internal.
	gceHostname = regexp.MustCompile(`^([a-z]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9-]+)?\.c\.([a-z][a-z0-9-]{4,28}[a-z0-9])\.internal$`)
	gceZone     = regexp.MustCompile(`^projects/[0-9]+/zones/([a-z]+-[a-z]+[0-9]-[a-z])$`)
)

// The chassis tag Azure gives every virtual machine.
const azureChassis = "7783-7084-3265-9085-8269-3286-77"

// instanceID returns "aws:i-…", "azure:<resource id>" or
// "gcp:<project>/<zone>/<name>", or "" when the files do not say for certain.
// The firmware says which cloud it is, so that an id in the same form from
// another cloud is not taken for one of these.
func instanceID(f rootFiles) string {
	const dmi = "sys/class/dmi/id/"
	vendor, product := f.line(dmi+"sys_vendor"), f.line(dmi+"product_name")
	switch {
	case vendor == "Amazon EC2" || strings.Contains(f.line(dmi+"product_version"), "amazon"):
		for _, id := range []string{f.line(dmi + "board_asset_tag"), f.line("var/lib/cloud/data/instance-id")} {
			if ec2Instance.MatchString(id) {
				return "aws:" + id
			}
		}
	case f.line(dmi+"chassis_asset_tag") == azureChassis:
		id := strings.ToLower(cloudInit(f).DS.Meta.IMDS.Compute.ResourceID)
		if len(id) <= 512 && azureVM.MatchString(id) {
			return "azure:" + id
		}
	case product == "Google Compute Engine":
		meta := cloudInit(f).DS.Meta
		name := gceHostname.FindStringSubmatch(meta.LocalHostname)
		zone := gceZone.FindStringSubmatch(meta.AvailabilityZone)
		if name != nil && zone != nil {
			return "gcp:" + name[4] + "/" + zone[1] + "/" + name[1]
		}
	}
	return ""
}

type instanceData struct {
	DS struct {
		Meta struct {
			LocalHostname    string `json:"local-hostname"`
			AvailabilityZone string `json:"availability-zone"`
			IMDS             struct {
				Compute struct {
					ResourceID string `json:"resourceId"`
				} `json:"compute"`
			} `json:"imds"`
		} `json:"meta_data"`
	} `json:"ds"`
}

// cloudInit reads what cloud-init kept of the metadata. The file anyone may
// read has the secret parts taken out of it.
func cloudInit(f rootFiles) instanceData {
	var out instanceData
	data, err := f.read("run/cloud-init/instance-data.json", 1<<20)
	if err != nil {
		return out
	}
	defer clear(data)
	if json.Unmarshal(data, &out) != nil {
		return instanceData{}
	}
	return out
}
