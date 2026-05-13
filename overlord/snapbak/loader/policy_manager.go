package loader

import (
	"fmt"
	"log"
)

// PolicyManager handles updating BPF maps with user-defined or Snap interfaces
type PolicyManager struct {
	bpfLoader *BpfLoader
}

// NewPolicyManager creates a new policy manager wrapping the bpf loader
func NewPolicyManager(bLoader *BpfLoader) *PolicyManager {
	return &PolicyManager{
		bpfLoader: bLoader,
	}
}

// AllowNetwork grants or revokes network access for a tracked cgroup
func (pm *PolicyManager) AllowNetwork(cgroupId uint64, allow bool) error {
	var val uint8
	if allow {
		val = 1
	}

	err := pm.bpfLoader.objs.NetPolicyMap.Put(&cgroupId, &val)
	if err != nil {
		return fmt.Errorf("failed to update network policy in map: %v", err)
	}

	log.Printf("Network policy updated in kernel for cgroup %d: allowed=%v\n", cgroupId, allow)
	return nil
}

// PathKey matches the BPF struct path_key for LPM matching
type PathKey struct {
	PrefixLen uint32
	CgroupId  uint64
	Path      [256]byte
}

// AllowPath grants access to a specific file path prefix for a specific cgroup
// perms: 1=read, 2=write, 4=execute
func (pm *PolicyManager) AllowPath(cgroupId uint64, path string, perms uint32) error {
	if len(path) >= 256 {
		return fmt.Errorf("path exceeds maximum length of 255 characters")
	}

	// prefixlen is calculated in bits (64 for cgroup_id + path bits)
	key := PathKey{
		PrefixLen: uint32((len(path) * 8) + 64),
		CgroupId:  cgroupId,
	}
	copy(key.Path[:], path)

	err := pm.bpfLoader.objs.FilePolicyMap.Put(&key, &perms)
	if err != nil {
		return fmt.Errorf("failed to update file policy in map: %v", err)
	}

	log.Printf("Path policy updated in kernel for cgroup %d: path=%s, perms=%d\n", cgroupId, path, perms)
	return nil
}

// SimulatePromptingClient simulates what happens when the Ubuntu prompting client grants access
func (pm *PolicyManager) SimulatePromptingClient(cgroupId uint64, path string) {
	log.Println("Prompting Client: User granted access to", path)
	// Example: grant read/write (3)
	if err := pm.AllowPath(cgroupId, path, 3); err != nil {
		log.Printf("Error granting access: %v", err)
	}
}
