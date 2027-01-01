package collector

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Vasant18/Kestrel/internal/model"
)

// A disk copy older than this is worth a word.
const staleDisk = 7 * 24 * time.Hour

var (
	// What Trivy is given for a copy of a disk: an EBS snapshot or a machine
	// image.
	diskTarget = regexp.MustCompile(`^(ebs:snap|ami:ami)-([0-9a-f]{8}|[0-9a-f]{17})$`)
	awsRegion  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,2}-[0-9]{1,2}$`)
)

// diskMachines returns the machines of the scan that have a disk copy to read,
// and says which have none or can not be read.
func (e *enrichment) diskMachines() []model.Node {
	var out []model.Node
	var none, other []string
	for _, n := range e.b.Nodes() {
		if n.Type != model.NodeMachine || model.Bool(n.Properties, model.PropStub) ||
			model.String(n.Properties, model.PropCVEScan) == model.CVEScanOK {
			continue
		}
		provider := model.String(n.Properties, model.PropProvider)
		switch {
		case provider == model.SourceAzure || provider == model.SourceGCP:
			other = append(other, short(n.Label, 128))
		case model.String(n.Properties, model.PropScanTarget) != "":
			out = append(out, n)
		case provider == model.SourceAWS:
			none = append(none, short(n.Label, 128))
		}
	}
	if len(other) > 0 {
		e.warnings = append(e.warnings, fmt.Sprintf("disks of Azure and Google Cloud machines can not be read, so their vulnerabilities are unknown: %d (%s)", len(other), some(other)))
	}
	if len(none) > 0 {
		e.warnings = append(e.warnings, fmt.Sprintf("machines without a snapshot or image of their disk, so their vulnerabilities are unknown: %d (%s)", len(none), some(none)))
	}
	return out
}

// disks scans each disk copy once and puts the result on its machines.
func (e *enrichment) disks(ctx context.Context, machines []model.Node) error {
	type disk struct{ target, region string }
	var order []disk
	byDisk := map[disk][]model.Node{}
	for _, m := range machines {
		d := disk{model.String(m.Properties, model.PropScanTarget), model.String(m.Properties, model.PropRegion)}
		if _, seen := byDisk[d]; !seen {
			order = append(order, d)
		}
		byDisk[d] = append(byDisk[d], m)
	}
	for _, d := range order {
		users := byDisk[d]
		var names []string
		for _, m := range users {
			names = append(names, short(m.Label, 128))
		}
		who := strings.Join(names, ", ")
		res, err := e.disk(ctx, d.target, d.region)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		e.record(users, who, "disk", res, err)
		if err != nil {
			continue
		}
		for _, m := range users {
			res.facts(e.b, m.ID)
		}
		// The oldest copy speaks for all that share it.
		e.warnings = append(e.warnings, age(who, users[0])...)
	}
	return nil
}

func age(who string, m model.Node) []string {
	at, known := model.Time(m.Properties, model.PropScanTargetAt)
	if !known {
		return []string{fmt.Sprintf("vulnerabilities of %s come from a copy of its disk made at an unknown time", who)}
	}
	if old := time.Since(at); old > staleDisk {
		return []string{fmt.Sprintf("vulnerabilities of %s come from a copy of its disk made %d days ago; what was installed or updated since is not seen", who, int(old.Hours()/24))}
	}
	return nil
}

func (e *enrichment) disk(ctx context.Context, target, region string) (packageResult, error) {
	// Anything else could be a file, an option or another kind of target.
	if !diskTarget.MatchString(target) {
		return packageResult{}, errors.New("its disk copy is not named as an EBS snapshot or a machine image")
	}
	if !awsRegion.MatchString(region) {
		return packageResult{}, errors.New("its region is not known")
	}
	env := environment(baseVariables, awsVariables)
	if e.opts.AWSProfile != "" {
		env = append(env, "AWS_PROFILE="+e.opts.AWSProfile)
	}
	log := &trivyLog{}
	data, err := e.run.run(ctx, env, log, e.run.args("vm", logged("--aws-region", region), target)...)
	res, _, err := readPackages(data, err, log)
	return res, err
}
