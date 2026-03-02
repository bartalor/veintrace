package profiler

// Sample holds one aggregated syscall measurement.
type Sample struct {
	SyscallNr uint32
	Count     uint64
	TotalNs   uint64
}

// Collector is the interface every measurement plane must implement.
type Collector interface {
	Start(pid uint32) error
	Stop() error
	Collect() ([]Sample, error)
}
