// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// ── Maps ─────────────────────────────────────────────────────────────────────

// config[0] holds the target tgid (process ID). 0 = trace all.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, u32);
    __type(value, u64);
} cfg SEC(".maps");

// Tracks the syscall entry timestamp per thread while a syscall is in flight.
struct entry_t {
    u64 ts;
    u64 syscall_nr;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 10240);
    __type(key, u32);              // tid
    __type(value, struct entry_t);
} in_flight SEC(".maps");

// Accumulates count and total nanoseconds per (pid, syscall_nr) pair.
struct syscall_key_t {
    u32 pid;
    u32 syscall_nr;
};

struct syscall_val_t {
    u64 count;
    u64 total_ns;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, struct syscall_key_t);
    __type(value, struct syscall_val_t);
} syscall_stats SEC(".maps");

// ── Helpers ───────────────────────────────────────────────────────────────────

static __always_inline int target_pid_matches(u32 tgid) {
    u32 key = 0;
    u64 *target = bpf_map_lookup_elem(&cfg, &key);
    if (!target || *target == 0)
        return 0;
    return tgid == (u32)*target;
}

// ── Tracepoint handlers ───────────────────────────────────────────────────────

SEC("tracepoint/raw_syscalls/sys_enter")
int handle_sys_enter(struct trace_event_raw_sys_enter *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid     = pid_tgid >> 32;
    u32 tid      = (u32)pid_tgid;

    if (!target_pid_matches(tgid))
        return 0;

    struct entry_t entry = {
        .ts         = bpf_ktime_get_ns(),
        .syscall_nr = ctx->id,
    };
    bpf_map_update_elem(&in_flight, &tid, &entry, BPF_ANY);
    return 0;
}

SEC("tracepoint/raw_syscalls/sys_exit")
int handle_sys_exit(struct trace_event_raw_sys_exit *ctx)
{
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 tgid     = pid_tgid >> 32;
    u32 tid      = (u32)pid_tgid;

    struct entry_t *entry = bpf_map_lookup_elem(&in_flight, &tid);
    if (!entry)
        return 0;

    u64 delta      = bpf_ktime_get_ns() - entry->ts;
    u32 syscall_nr = (u32)entry->syscall_nr;
    bpf_map_delete_elem(&in_flight, &tid);

    struct syscall_key_t skey = { .pid = tgid, .syscall_nr = syscall_nr };
    struct syscall_val_t *val = bpf_map_lookup_elem(&syscall_stats, &skey);
    if (val) {
        __sync_fetch_and_add(&val->count, 1);
        __sync_fetch_and_add(&val->total_ns, delta);
    } else {
        struct syscall_val_t new_val = { .count = 1, .total_ns = delta };
        bpf_map_update_elem(&syscall_stats, &skey, &new_val, BPF_NOEXIST);
    }
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
