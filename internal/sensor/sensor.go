package sensor

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/Vasant18/Kestrel/internal/model"
	"github.com/Vasant18/Kestrel/internal/rules"
)

// Options configure Run.
type Options struct {
	Rules          *rules.Set
	Store          Store
	Notifiers      []model.Notifier
	ContainersOnly bool
	DockerHost     string    // "" for DOCKER_HOST, then the default socket
	Log            io.Writer // status and warnings; nil for standard error
	// KillRules are the ids of runtime rules whose matches are killed, when
	// the process is in a container. Empty: nothing is ever killed.
	KillRules []string
}

func (o *Options) check() error {
	if o.Rules == nil || len(o.Rules.Runtime) == 0 {
		return errors.New("watch: there are no runtime rules")
	}
	if o.Store == nil {
		return errors.New("watch: no store")
	}
	for _, id := range o.KillRules {
		if !slices.ContainsFunc(o.Rules.Runtime, func(r rules.RuntimeRule) bool { return r.ID == id }) {
			return fmt.Errorf("watch: asked to kill on rule %.32q, which is not a runtime rule that is loaded", id)
		}
	}
	_, err := newFilter(o.Rules)
	return err
}

const (
	capSysAdmin = 21
	capPerfmon  = 38
	capBPF      = 39
)

// canTrace reads the effective capabilities from /proc/self/status.
func canTrace(status string) bool {
	for line := range strings.Lines(status) {
		hex, ok := strings.CutPrefix(line, "CapEff:")
		if !ok {
			continue
		}
		caps, err := strconv.ParseUint(strings.TrimSpace(hex), 16, 64)
		if err != nil {
			return false
		}
		has := func(c int) bool { return caps&(1<<c) != 0 }
		return has(capSysAdmin) || has(capBPF) && has(capPerfmon)
	}
	return false
}
