GO      := /usr/local/go/bin/go
CLANG   := clang

.PHONY: generate build clean

generate:
	$(GO) generate ./...

build: generate
	$(GO) build -o veintrace ./cmd/veintrace

clean:
	rm -f veintrace
	rm -f internal/profiler/*_bpfel.go
	rm -f internal/profiler/*_bpfeb.go
	rm -f internal/profiler/*.o
