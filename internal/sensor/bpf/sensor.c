/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
#include "kestrel_bpf.h"

#define KIND_EXEC 1
#define KIND_CONNECT 2
#define KIND_FILE 3

#define FAMILY_UNIX 1
#define FAMILY_INET 2
#define FAMILY_INET6 10

#define PATH_SIZE 256
#define KEY_SIZE 16 /* bytes of a path that are compared here */
#define SCAN_SIZE 64 /* bytes read to find them */
#define PARENT 0x2f2e2e /* "/.." */
#define UNIX_PATH_SIZE 108
#define PID_LEVELS 8

#define COUNT_DROPPED 0
#define COUNT_UNREADABLE 1

/* The layout is read by event.go. */
struct event {
	__u64 cgroup_id;
	__u64 start; /* when the process started, in nanoseconds since boot */
	__u32 pid;
	__u32 ppid;
	__u32 uid;
	__u32 ns_pid; /* the pid as Kestrel sees it, 0 when it does not */
	__u16 kind;
	__u16 family;
	__u16 port; /* network byte order */
	__u16 pad;
	__u8 addr[16];
	char comm[16];
	char filename[PATH_SIZE];
};

struct path_key {
	__u32 bits;
	char data[KEY_SIZE];
};

/* The inode of Kestrel's PID namespace. */
const volatile __u32 pid_namespace = 0;
/* Whether a rule asks about network connections. */
const volatile __u8 want_inet = 0;

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1024 * 1024);
} events SEC(".maps");

/* Events that did not fit in the ring buffer, and arguments that could not be
 * read from the process. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 2);
	__type(key, __u32);
	__type(value, __u64);
} lost SEC(".maps");

/* What is built while a path is walked. It lives in a map and not on the stack
 * because the verifier does not follow values there, and would otherwise try
 * every position of every part. */
struct walk {
	struct path_key key;
	char name[KEY_SIZE];
	/* Volatile, so that they are read from the map each time: a compiler that
	 * carries them in registers gives the verifier one state for each value. */
	volatile __u32 base; /* where in the path the last part begins */
	volatile __u32 n;    /* bytes in the key */
};

struct work {
	struct event event;
	struct walk walk;
};

/* Room to build an event in; it does not fit on the stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct work);
} scratch SEC(".maps");

/* Values of prefixes, the same as in filter.go. */
#define PASS 1	       /* any path that starts so */
#define PASS_BY_NAME 2 /* only when its last part is in names as well */

/* The fixed starts of the paths that file rules name. Filled from user space. */
struct {
	__uint(type, BPF_MAP_TYPE_LPM_TRIE);
	__uint(max_entries, 1024);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(key_size, sizeof(struct path_key));
	__uint(value_size, 1);
} prefixes SEC(".maps");

/* Their last parts, for files opened by a relative name and for PASS_BY_NAME. */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__uint(key_size, KEY_SIZE);
	__uint(value_size, 1);
} names SEC(".maps");

/* Masks a value in a way the compiler can not take out again. */
#define bounded(v, mask) asm volatile("%0 &= " #mask : "+r"(v))

static __always_inline void count(__u32 which)
{
	__u64 *n = bpf_map_lookup_elem(&lost, &which);
	if (n)
		*n += 1;
}

/* The pid of the process in Kestrel's PID namespace, which may be an ancestor
 * of its own. */
static __always_inline __u32 pid_here(struct task_struct *leader)
{
	struct pid *pid = 0;
	__u32 level = 0;

	bpf_probe_read_kernel(&pid, sizeof(pid), &leader->thread_pid);
	if (!pid)
		return 0;
	bpf_probe_read_kernel(&level, sizeof(level), &pid->level);

	/* Older kernels declare numbers with one element, so the others are
	 * found by the size of one and not by their index. */
	const void *first = &pid->numbers[0];
	__u32 size = type_size(struct upid);
#pragma unroll
	for (int i = 0; i < PID_LEVELS; i++) {
		const struct upid *entry = first + i * size;
		struct pid_namespace *ns = 0;
		__u32 inum = 0, nr = 0;

		if (i > level)
			break;
		bpf_probe_read_kernel(&ns, sizeof(ns), &entry->ns);
		if (!ns)
			break;
		bpf_probe_read_kernel(&inum, sizeof(inum), &ns->ns.inum);
		if (inum != pid_namespace)
			continue;
		bpf_probe_read_kernel(&nr, sizeof(nr), &entry->nr);
		return nr;
	}
	return 0;
}

/* Everything about the process. The caller sets the rest. */
static __always_inline void describe(struct event *e, __u16 kind)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct task_struct *parent = 0, *leader = 0;

	e->cgroup_id = bpf_get_current_cgroup_id();
	e->pid = bpf_get_current_pid_tgid() >> 32;
	e->uid = (__u32)bpf_get_current_uid_gid();
	e->ppid = 0;
	e->start = 0;
	e->ns_pid = 0;
	e->kind = kind;
	e->family = 0;
	e->port = 0;
	e->pad = 0;
	__builtin_memset(e->addr, 0, sizeof(e->addr));

	bpf_probe_read_kernel(&parent, sizeof(parent), &task->real_parent);
	if (parent)
		bpf_probe_read_kernel(&e->ppid, sizeof(e->ppid), &parent->tgid);

	/* The process, not the thread: its name and its start are what /proc
	 * shows for the pid. */
	bpf_probe_read_kernel(&leader, sizeof(leader), &task->group_leader);
	if (!leader) {
		bpf_get_current_comm(e->comm, sizeof(e->comm));
		return;
	}
	bpf_probe_read_kernel(&e->start, sizeof(e->start), &leader->start_boottime);
	bpf_probe_read_kernel(e->comm, sizeof(e->comm), &leader->comm);
	e->ns_pid = pid_here(leader);
}

static __always_inline struct work *new_event(__u16 kind)
{
	__u32 zero = 0;
	struct work *work = bpf_map_lookup_elem(&scratch, &zero);

	if (work)
		describe(&work->event, kind);
	return work;
}

static __always_inline void send(struct event *e)
{
	if (bpf_ringbuf_output(&events, e, sizeof(*e), 0))
		count(COUNT_DROPPED);
}

/* What the rules say about the start of an absolute path: 0 or a value of
 * prefixes. */
static __always_inline int start_wanted(const char *path, struct walk *w)
{
	__u32 i;

	for (i = 0; i < SCAN_SIZE && w->n < KEY_SIZE; i++) {
		char c = path[i];
		char next;

		if (!c)
			break;
		next = path[i + 1];
		if (c == '/') {
			if (next == '/')
				continue;
			if (next == '.' && path[i + 2] == '/')
				continue;
		} else if (c == '.' && i && path[i - 1] == '/' && next == '/') {
			continue;
		}
		__u32 n = w->n;
		w->key.data[n & (KEY_SIZE - 1)] = c;
		w->n = n + 1;
	}
	/* So many slashes that the start is still not known: pass it on. */
	if (i == SCAN_SIZE && w->n < KEY_SIZE)
		return PASS;
	__u8 *found = bpf_map_lookup_elem(&prefixes, &w->key);
	return found ? *found : 0;
}

/*
 * Whether a file rule can be about the path. It only has to say no to what can
 * not match: user space judges the rest exactly.
 *
 * An absolute path is compared by its start, with "//" and "/./" taken out. One
 * with ".." in it is passed on, to be cleaned where there is room for it. A
 * relative path is compared by its last part, and so is an absolute one when the
 * start alone says too little.
 */
static __always_inline int path_wanted(struct work *work)
{
	const char *path = work->event.filename;
	struct walk *w = &work->walk;
	__u32 i;

	__builtin_memset(w, 0, sizeof(*w));
	w->key.bits = KEY_SIZE * 8;

	__u32 last = 0; /* the three characters before the one looked at */
	for (i = 0; i < PATH_SIZE; i++) {
		__u8 c = path[i];

		if (c == '/' || !c) {
			if ((last & 0xffffff) == PARENT && path[0] == '/')
				return 1;
			if (!c)
				break;
			w->base = i + 1;
		}
		last = last << 8 | c;
	}

	if (path[0] == '/') {
		int verdict = start_wanted(path, w);

		if (verdict != PASS_BY_NAME)
			return verdict;
	}

	__u32 base = w->base;

	for (i = 0; i < KEY_SIZE; i++) {
		char c = path[(base + i) & (PATH_SIZE - 1)];

		if (!c)
			break;
		w->name[i] = c;
	}
	return w->name[0] && bpf_map_lookup_elem(&names, w->name) != 0;
}

SEC("tracepoint/sched/sched_process_exec")
int trace_exec(struct trace_event_raw_sched_process_exec *ctx)
{
	struct event *e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		count(COUNT_DROPPED);
		return 0;
	}
	describe(e, KIND_EXEC);

	__u32 off = ctx->__data_loc_filename & 0xFFFF;
	if (bpf_probe_read_kernel_str(e->filename, sizeof(e->filename), (void *)ctx + off) < 0)
		e->filename[0] = 0;

	bpf_ringbuf_submit(e, 0);
	return 0;
}

static __always_inline int opened(const char *user_path)
{
	struct work *work = new_event(KIND_FILE);

	if (!work)
		return 0;
	struct event *e = &work->event;
	if (bpf_probe_read_user_str(e->filename, sizeof(e->filename), user_path) < 0) {
		count(COUNT_UNREADABLE);
		return 0;
	}
	if (path_wanted(work))
		send(e);
	return 0;
}

/* openat and openat2 both take the path second. */
SEC("tracepoint/syscalls/sys_enter_openat")
int trace_openat(struct trace_event_raw_sys_enter *ctx)
{
	return opened((const char *)ctx->args[1]);
}

/* The older call, which some C libraries still use where it exists. */
SEC("tracepoint/syscalls/sys_enter_open")
int trace_open(struct trace_event_raw_sys_enter *ctx)
{
	return opened((const char *)ctx->args[0]);
}

SEC("tracepoint/syscalls/sys_enter_connect")
int trace_connect(struct trace_event_raw_sys_enter *ctx)
{
	const char *address = (const char *)ctx->args[1];
	__u32 size = ctx->args[2];
	__u16 family = 0;

	if (size < sizeof(family))
		return 0;
	if (bpf_probe_read_user(&family, sizeof(family), address)) {
		count(COUNT_UNREADABLE);
		return 0;
	}

	if (family == FAMILY_UNIX) {
		/* A connection to a socket file is how it is opened, so the file
		 * rules judge it. */
		__u32 length = size - sizeof(family);

		if (!length || length > UNIX_PATH_SIZE)
			return 0;
		struct work *work = new_event(KIND_FILE);
		if (!work)
			return 0;
		struct event *e = &work->event;
		e->family = family;
		/* The mask has to be on the value that is passed on, or the
		 * verifier does not see the bound. */
		bounded(length, 127);
		if (bpf_probe_read_user(e->filename, length, address + sizeof(family))) {
			count(COUNT_UNREADABLE);
			return 0;
		}
		e->filename[length] = 0;
		if (e->filename[0] && path_wanted(work))
			send(e);
		return 0;
	}

	if (!want_inet || (family != FAMILY_INET && family != FAMILY_INET6))
		return 0;
	/* struct sockaddr_in and sockaddr_in6 begin with family and port. */
	if (size < (family == FAMILY_INET ? 8 : 24))
		return 0;
	struct work *work = new_event(KIND_CONNECT);
	if (!work)
		return 0;
	struct event *e = &work->event;
	e->family = family;
	e->filename[0] = 0;
	if (bpf_probe_read_user(&e->port, sizeof(e->port), address + 2) ||
	    (family == FAMILY_INET ? bpf_probe_read_user(e->addr, 4, address + 4)
				   : bpf_probe_read_user(e->addr, 16, address + 8))) {
		count(COUNT_UNREADABLE);
		return 0;
	}
	send(e);
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
