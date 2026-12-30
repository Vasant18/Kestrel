package sensor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"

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

// Run watches program starts until ctx ends.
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

	res := &resolver{cgroupRoot: cgroupRoot, procRoot: "/proc", useProc: inInitPIDNamespace()}
	docker, running, err := connect(ctx, o.DockerHost)
	if err != nil {
		log.printf("alerts will carry container ids without names: %s", clean(err))
	}
	if len(running) > 0 && res.visible(running) == 0 {
		if !res.useProc {
			return fmt.Errorf("watch: Docker runs %d containers but none of their cgroups is visible under %s; "+
				"if Kestrel is in a container, start it with --cgroupns=host", len(running), cgroupRoot)
		}
		log.printf("no container cgroup is visible under %s; containers are identified only while their processes live", cgroupRoot)
	}

	if err := rlimit.RemoveMemlock(); err != nil {
		return fmt.Errorf("watch: cannot raise the locked memory limit: %w", err)
	}
	var objs execObjects
	if err := loadExecObjects(&objs, nil); err != nil {
		return fmt.Errorf("watch: the kernel refused the program: %w", err)
	}
	defer objs.Close()
	tp, err := link.Tracepoint("sched", "sched_process_exec", objs.TraceExec, nil)
	if err != nil {
		return fmt.Errorf("watch: cannot attach to sched_process_exec (is tracefs mounted? "+
			"mount -t tracefs nodev /sys/kernel/tracing): %w", err)
	}
	defer tp.Close()
	reader, err := ringbuf.NewReader(objs.Events)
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
	}
	for _, n := range o.Notifiers {
		p.senders = append(p.senders, startSender(n, count, log))
	}
	defer func() {
		for _, s := range p.senders {
			s.close()
		}
	}()

	lost := func() uint64 {
		var perCPU []uint64
		var total uint64
		if err := objs.Dropped.Lookup(uint32(0), &perCPU); err == nil {
			for _, n := range perCPU {
				total += n
			}
		}
		return total
	}

	ctx, stop := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer stop()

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
				if s := count.summary(lost()); s != "" && s != reported {
					reported = s
					log.printf("so far: %s", s)
				}
			}
		}
	})

	log.printf("watching program starts (containers running: %d, rules: %d)", len(running), len(o.Rules.Runtime))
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
	if s := count.summary(lost()); s != "" {
		log.printf("in total: %s", s)
	}
	return nil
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
