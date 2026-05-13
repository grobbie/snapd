package loader

import (
	"fmt"
	"log"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -target bpfel -cc clang snapbakLSM ../../../../snapbak/bpf/snapbak_lsm.c -- -I../../../../snapbak/bpf/headers -I/usr/include/x86_64-linux-gnu

// BpfLoader manages the lifecycle of the eBPF program and maps
type BpfLoader struct {
	objs  snapbakLSMObjects
	links []link.Link
}

// NewBpfLoader initializes and loads the eBPF program into the kernel
func NewBpfLoader() (*BpfLoader, error) {
	// Allow the current process to lock memory for eBPF resources.
	if err := rlimit.RemoveMemlock(); err != nil {
		return nil, fmt.Errorf("failed to remove memlock: %v", err)
	}

	loader := &BpfLoader{}

	// Load pre-compiled programs and maps into the kernel.
	if err := loadSnapbakLSMObjects(&loader.objs, nil); err != nil {
		return nil, fmt.Errorf("failed to load BPF objects: %v", err)
	}

	// Attach LSM hooks
	hooks := map[string]*ebpf.Program{
		"lsm/file_open":      loader.objs.SnapbakFileOpen,
		"lsm/socket_connect": loader.objs.SnapbakSocketConnect,
		"lsm/socket_bind":    loader.objs.SnapbakSocketBind,
		"lsm/task_alloc":     loader.objs.SnapbakTaskAlloc,
		"lsm/task_free":      loader.objs.SnapbakTaskFree,
	}

	for hookName, prog := range hooks {
		l, err := link.AttachLSM(link.LSMOptions{
			Program: prog,
		})
		if err != nil {
			loader.Close()
			return nil, fmt.Errorf("failed to attach %s: %v", hookName, err)
		}
		loader.links = append(loader.links, l)
		log.Printf("Attached LSM hook: %s\n", hookName)
	}

	return loader, nil
}

// TrackApp registers a new Flatpak's cgroup and primary PID
func (b *BpfLoader) TrackApp(cgroupId uint64, primaryPid uint32) error {
	val := uint8(1)
	err := b.objs.TrackedCgroups.Put(&cgroupId, &val)
	if err != nil {
		return fmt.Errorf("failed to track cgroup: %v", err)
	}
	log.Printf("Kernel Tracking Flatpak App: cgroup=%d, pid=%d\n", cgroupId, primaryPid)
	return nil
}

// Close detaches hooks and closes BPF objects
func (b *BpfLoader) Close() {
	for _, l := range b.links {
		l.Close()
	}
	b.objs.Close()
	log.Println("BPF hooks detached and objects closed.")
}
