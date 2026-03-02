# veintrace

CLI performance profiler using eBPF. Monitors a target process and shows where time is being spent — syscall latency, on-CPU time, and off-CPU time.

## Requirements

- Linux kernel 5.8+ with BTF enabled
- clang
- libbpf-dev
- bpftool (for generating `vmlinux.h`)
- Go 1.25+

## Build

```bash
# Generate vmlinux.h from the running kernel (once per machine)
bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/vmlinux.h

make build
```

## Run

```bash
sudo ./veintrace --pid <pid>
```

## Project structure

```
bpf/                    BPF C programs (kernel side)
cmd/veintrace/          CLI entry point
internal/profiler/      Collectors: BPF loader, map readers
internal/tui/           Terminal UI (coming soon)
```

## Status

- [x] Syscall latency collector
- [ ] On-CPU time collector
- [ ] Off-CPU time collector
- [ ] Live TUI table
