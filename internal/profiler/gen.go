package profiler

//go:generate bpf2go SyscallLatency ../../bpf/syscall_latency.bpf.c -- -I../../bpf -I/usr/include
