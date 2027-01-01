package sensor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"

	"github.com/Vasant18/Kestrel/internal/dockerapi"
	"github.com/Vasant18/Kestrel/internal/model"
)

const (
	cgroupRoot     = "/sys/fs/cgroup"
	initPIDNS      = 0xEFFFFFFC // the inode of the first PID namespace
	refreshEvery   = 10 * time.Second
	reconnectAfter = 5 * time.Second
)

// Run watches program starts, connections and opened files, as far as the rules
// ask about them, until ctx ends.
func Run(ctx context.Context, o Options) error {
	if err := o.check(); err != nil {
		return err
	}
	if o.Log == nil {
		o.Log = os.Stderr
	}
	log := &logger{w: o.Log}
	if err := checkHost(); err != nil {
		return err
	}
	f, err := newFilter(o.Rules)
	if err != nil {
		return err
	}

	res := &resolver{cgroupRoot: cgroupRoot, procRoot: "/proc", useProc: inInitPIDNamespace()}
	docker, running, err := connect(ctx, o.DockerHost)
	if err != nil {
		log.printf("Docker can not be asked, so containers have the names of the last scan, or their ids: %s", clean(err))
	}
	if len(running) > 0 && res.visible(running) == 0 {
		if !res.useProc {
			return fmt.Errorf("watch: Docker runs %d containers but none of their cgroups is visible under %s; "+
				"if Kestrel is in a container, start it with --cgroupns=host", len(running), cgroupRoot)
		}
		log.printf("no container cgroup is visible under %s; containers are identified only while their processes live", cgroupRoot)
	}

	var stop *killer
	if len(o.KillRules) > 0 {
		if stop, err = newKiller(o.KillRules, res); err != nil {
			return fmt.Errorf("watch: cannot kill processes: %w", err)
		}
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("watch: cannot raise the locked memory limit: %w", err)
	}
	kernel, err := attach(f)
	if err != nil {
		return err
	}
	defer kernel.close()
	reader, err := ringbuf.NewReader(kernel.coll.Maps[sensorMapEvents])
	if err != nil {
		return fmt.Errorf("watch: cannot read events: %w", err)
	}
	defer reader.Close()

	containerNames := &names{}
	if docker != nil {
		containerNames.lookup = func(ctx context.Context, id string) (containerInfo, error) {
			c, err := docker.Inspect(ctx, id)
			if err != nil {
				return containerInfo{}, err
			}
			check := c.Config.Healthcheck
			return containerInfo{name: c.Name, health: newHealthcheck(check.Test, check.Interval)}, nil
		}
	}
	enr := &enricher{store: o.Store}
	if err := enr.refresh(ctx); err != nil {
		log.printf("cannot read the last scan: %s", clean(err))
	}
	if enr.scanned().IsZero() {
		log.printf("there is no scan yet, so alerts carry no blast radius; run kestrel scan")
	}

	count := &counters{}
	p := &pipeline{
		rules:          o.Rules,
		containersOnly: o.ContainersOnly,
		resolve:        res.resolve,
		names:          containerNames,
		enricher:       enr,
		counters:       count,
		log:            log,
		now:            time.Now,
		killer:         stop,
		self:           uint32(os.Getpid()),
	}
	for _, n := range o.Notifiers {
		p.senders = append(p.senders, startSender(n, count, log))
	}
	defer func() {
		for _, s := range p.senders {
			s.close()
		}
	}()

	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()

	if docker != nil {
		wg.Go(func() { follow(ctx, docker, res, containerNames, log) })
	}
	wg.Go(func() {
		tick := time.NewTicker(refreshEvery)
		defer tick.Stop()
		reported := ""
		for {
			select {
			case <-ctx.Done():
				// Ends the blocked read below.
				reader.Close()
				return
			case <-tick.C:
				if err := enr.refresh(ctx); err != nil && ctx.Err() == nil {
					log.printf("cannot read the last scan: %s", clean(err))
				}
				if s := count.summary(kernel.lost()); s != "" && s != reported {
					reported = s
					log.printf("so far: %s", s)
				}
			}
		}
	})

	log.printf("watching %s (containers running: %d, rules: %d)", watched(f), len(running), len(o.Rules.Runtime))
	if stop != nil {
		log.printf("processes in containers that match %s are killed", strings.Join(slices.Sorted(slices.Values(o.KillRules)), ", "))
	}
	var record ringbuf.Record
	for {
		if err := reader.ReadInto(&record); err != nil {
			if errors.Is(err, ringbuf.ErrClosed) && ctx.Err() != nil {
				break
			}
			return fmt.Errorf("watch: reading events: %w", err)
		}
		ev, err := decodeEvent(record.RawSample, time.Now())
		if err != nil {
			return err
		}
		p.handle(ctx, ev)
	}
	if s := count.summary(kernel.lost()); s != "" {
		log.printf("in total: %s", s)
	}
	return nil
}

func watched(f filter) string {
	var parts []string
	if f.exec {
		parts = append(parts, "program starts")
	}
	if f.connect {
		parts = append(parts, "connections")
	}
	if f.file {
		parts = append(parts, "opened files")
	}
	return strings.Join(parts, ", ")
}

// attached is what runs in the kernel.
type attached struct {
	coll  *ebpf.Collection
	links []link.Link
}

func (a *attached) close() {
	for _, l := range a.links {
		l.Close()
	}
	a.coll.Close()
}

// lost counts the events that did not fit in the buffer, and the paths and
// addresses that could not be read from a process.
func (a *attached) lost() (dropped, unreadable uint64) {
	sum := func(which uint32) (total uint64) {
		var perCPU []uint64
		if err := a.coll.Maps[sensorMapLost].Lookup(which, &perCPU); err == nil {
			for _, n := range perCPU {
				total += n
			}
		}
		return total
	}
	return sum(0), sum(1)
}

// load gives the programs what they read, and loads those that are needed.
func load(f filter, wanted []hook) (*ebpf.Collection, error) {
	spec, err := loadSensor()
	if err != nil {
		return nil, fmt.Errorf("watch: %w", err)
	}
	info, err := os.Stat("/proc/self/ns/pid")
	if err != nil {
		return nil, fmt.Errorf("watch: %w", err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return nil, errors.New("watch: cannot read the PID namespace")
	}
	if err := spec.Variables[sensorVarPidNamespace].Set(uint32(st.Ino)); err != nil {
		return nil, fmt.Errorf("watch: %w", err)
	}
	wantInet := uint8(0)
	if f.connect {
		wantInet = 1
	}
	if err := spec.Variables[sensorVarWantInet].Set(wantInet); err != nil {
		return nil, fmt.Errorf("watch: %w", err)
	}
	// A kernel that refuses a program nobody asked for must not stop the rest.
	for name := range spec.Programs {
		if !slices.ContainsFunc(wanted, func(h hook) bool { return h.program == name }) {
			delete(spec.Programs, name)
		}
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		return nil, fmt.Errorf("watch: the kernel refused the program: %w", err)
	}
	for key, value := range f.prefixes {
		if err := coll.Maps[sensorMapPrefixes].Put(key, value); err != nil {
			coll.Close()
			return nil, fmt.Errorf("watch: cannot set the file filter: %w", err)
		}
	}
	for _, name := range f.names {
		if err := coll.Maps[sensorMapNames].Put(name, uint8(1)); err != nil {
			coll.Close()
			return nil, fmt.Errorf("watch: cannot set the file filter: %w", err)
		}
	}
	return coll, nil
}

func attach(f filter) (*attached, error) {
	wanted := hooks(f, runtime.GOARCH)
	coll, err := load(f, wanted)
	if err != nil {
		return nil, err
	}
	a := &attached{coll: coll}
	for _, h := range wanted {
		l, err := link.Tracepoint(h.group, h.name, coll.Programs[h.program], nil)
		if err != nil {
			a.close()
			return nil, fmt.Errorf("watch: cannot attach to %s (is tracefs mounted? "+
				"mount -t tracefs nodev /sys/kernel/tracing): %w", h.name, err)
		}
		a.links = append(a.links, l)
	}
	return a, nil
}

// newKiller finds out what Kestrel itself is, so that it is never the target.
func newKiller(ids []string, res *resolver) (*killer, error) {
	self := os.Getpid()
	// /proc has to number processes as this process does.
	if seen, err := os.Readlink("/proc/self"); err != nil || seen != strconv.Itoa(self) {
		return nil, errors.New("/proc is not that of Kestrel's PID namespace")
	}
	p, err := openProcess(self)
	if err != nil {
		return nil, fmt.Errorf("this needs Linux 5.3 or newer: %w", err)
	}
	p.release()
	// Without the right to read these every kill would be refused one by one.
	for _, ns := range []string{"/proc/self/ns/mnt", "/proc/1/ns/mnt"} {
		if _, err := os.Readlink(ns); err != nil {
			return nil, fmt.Errorf("this needs root with the CAP_SYS_PTRACE and CAP_KILL capabilities: %w", err)
		}
	}
	k := &killer{
		rules:      map[string]bool{},
		procRoot:   res.procRoot,
		cgroupRoot: res.cgroupRoot,
		selfPID:    uint32(self),
		open:       openProcess,
	}
	for _, id := range ids {
		k.rules[id] = true
	}
	data, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return nil, err
	}
	if group, ok := unifiedCgroup(data); ok {
		k.selfContainer = containerIn(group)
	}
	return k, nil
}

func checkHost() error {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return fmt.Errorf("watch: %w", err)
	}
	if !canTrace(string(status)) {
		return errors.New("watch needs root, or the CAP_BPF and CAP_PERFMON capabilities; try sudo")
	}
	if _, err := os.Stat(cgroupRoot + "/cgroup.controllers"); err != nil {
		return errors.New("watch needs cgroup v2 mounted on " + cgroupRoot)
	}
	if _, err := os.Stat("/sys/kernel/btf/vmlinux"); err != nil {
		return errors.New("watch needs a kernel with BTF (/sys/kernel/btf/vmlinux), Linux 5.8 or newer")
	}
	return nil
}

func inInitPIDNamespace() bool {
	info, err := os.Stat("/proc/self/ns/pid")
	if err != nil {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Ino == initPIDNS
}

// connect returns a client and the ids of the running containers. The client is
// kept when only the listing fails: Docker may come back.
func connect(ctx context.Context, host string) (*dockerapi.Client, []string, error) {
	c, err := dockerapi.New(host)
	if err != nil {
		return nil, nil, err
	}
	list, err := c.List(ctx)
	if err != nil {
		return c, nil, err
	}
	ids := make([]string, len(list))
	for i, s := range list {
		ids[i] = s.ID
	}
	return c, ids, nil
}

// follow learns the names of containers as they start.
func follow(ctx context.Context, docker *dockerapi.Client, res *resolver, n *names, log *logger) {
	reported := false
	for {
		err := docker.Started(ctx, func(id string) {
			reported = false
			n.get(ctx, id)
			// A short-lived container may be gone already, so only a warning.
			if res.visible([]string{id}) == 0 {
				log.printf("the cgroup of new container %s is not visible", model.ShortID(id))
			}
		})
		if ctx.Err() != nil {
			return
		}
		if !reported {
			reported = true
			log.printf("lost the Docker event stream, retrying: %s", clean(err))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(reconnectAfter):
		}
	}
}
