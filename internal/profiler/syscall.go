package profiler

import (
	"fmt"

	"github.com/cilium/ebpf/link"
)

// SyscallCollector measures per-syscall call count and total latency.
type SyscallCollector struct {
	objs  SyscallLatencyObjects
	links []link.Link
}

func (c *SyscallCollector) Start(pid uint32) error {
	if err := LoadSyscallLatencyObjects(&c.objs, nil); err != nil {
		return fmt.Errorf("loading BPF objects: %w", err)
	}

	key := uint32(0)
	val := uint64(pid)
	if err := c.objs.Cfg.Put(&key, &val); err != nil {
		return fmt.Errorf("setting target pid: %w", err)
	}

	enterLink, err := link.Tracepoint("raw_syscalls", "sys_enter", c.objs.HandleSysEnter, nil)
	if err != nil {
		return fmt.Errorf("attaching sys_enter: %w", err)
	}
	c.links = append(c.links, enterLink)

	exitLink, err := link.Tracepoint("raw_syscalls", "sys_exit", c.objs.HandleSysExit, nil)
	if err != nil {
		return fmt.Errorf("attaching sys_exit: %w", err)
	}
	c.links = append(c.links, exitLink)

	return nil
}

func (c *SyscallCollector) Stop() error {
	for _, l := range c.links {
		l.Close()
	}
	return c.objs.Close()
}

func (c *SyscallCollector) Collect() ([]Sample, error) {
	var samples []Sample

	var key SyscallLatencySyscallKeyT
	var val SyscallLatencySyscallValT

	iter := c.objs.SyscallStats.Iterate()
	for iter.Next(&key, &val) {
		samples = append(samples, Sample{
			SyscallNr: key.SyscallNr,
			Count:     val.Count,
			TotalNs:   val.TotalNs,
		})
	}
	if err := iter.Err(); err != nil {
		return nil, fmt.Errorf("iterating syscall_stats: %w", err)
	}

	return samples, nil
}
