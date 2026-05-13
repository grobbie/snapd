// +build ignore

#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/lsm_hooks.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char __license[] SEC("license") = "GPL";

// Map to track allowed cgroup IDs
// Key: cgroup_id (u64)
// Value: u32 (1 if tracked, 0 otherwise)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u32);
} tracked_cgroups SEC(".maps");

// Map to track allowed PIDs/TGIDs to prevent escapes
// Key: tgid (u32)
// Value: u32 (1 if allowed)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, __u32);
} tracked_processes SEC(".maps");

// Map for coarse-grained network access
// Key: cgroup_id (u64)
// Value: u32 (1 if network is allowed, 0 otherwise)
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1024);
    __type(key, __u64);
    __type(value, __u32);
} net_policy_map SEC(".maps");

// Longest Prefix Match (LPM) Trie for file paths
// Key: struct bpf_lpm_trie_key + path string
// Value: permission bits (1 = read, 2 = write, 4 = execute)
#define MAX_PATH_LEN 256
struct path_key {
    __u32 prefixlen;
    char path[MAX_PATH_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 4096);
    __type(key, struct path_key);
    __type(value, __u32);
    __uint(map_flags, BPF_F_NO_PREALLOC);
} file_policy_map SEC(".maps");

// Helper to check if current task is tracked
static __always_inline int is_task_tracked() {
    __u64 cgrp_id = bpf_get_current_cgroup_id();
    __u32 *is_tracked = bpf_map_lookup_elem(&tracked_cgroups, &cgrp_id);
    if (!is_tracked || *is_tracked == 0) {
        return 0; // Not a tracked Flatpak cgroup
    }

    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u32 tgid = pid_tgid >> 32;
    __u32 *pid_tracked = bpf_map_lookup_elem(&tracked_processes, &tgid);
    if (!pid_tracked || *pid_tracked == 0) {
        return 0; // PID not tracked, possible jailbreak attempt
    }

    return 1;
}

// Hook: file_open
// Intercepts file open operations to enforce path-based access controls
SEC("lsm/file_open")
int BPF_PROG(snapbak_file_open, struct file *file)
{
    if (!is_task_tracked()) {
        return 0; // Allow by default for non-tracked apps
    }

    // In a real implementation with vmlinux.h, we would walk the dentry
    // to construct the full path. For simplicity in this demo, we assume
    // the path check logic or we delegate complex path reconstruction to 
    // a bpf_d_path helper if available, or we use a simplified check.
    // For now, let's assume we deny access to a hardcoded sensitive directory
    // or we check the LPM trie if we have the path.
    
    // Note: Reconstructing full paths in BPF is notoriously difficult without
    // bpf_d_path(). We'll assume bpf_d_path is available in our kernel.
    char path_buf[MAX_PATH_LEN] = {};
    long ret = bpf_d_path(&file->f_path, path_buf, sizeof(path_buf));
    if (ret > 0) {
        struct path_key pkey = {};
        pkey.prefixlen = ret * 8; // length in bits
        __builtin_memcpy(pkey.path, path_buf, sizeof(pkey.path));

        __u32 *perms = bpf_map_lookup_elem(&file_policy_map, &pkey);
        if (!perms) {
            // Path not found in allowed policies -> Deny access
            // (In reality we might have default allows for /usr, /etc, etc.)
            return -EACCES; 
        }
        
        // Example check: if file is opened for write but we only have read (1)
        int f_flags = BPF_CORE_READ(file, f_flags);
        if ((f_flags & 00000002) && !(*perms & 2)) {
            return -EACCES; // Write denied
        }
    }

    return 0;
}

// Hook: socket_connect
// Enforces coarse-grained network access
SEC("lsm/socket_connect")
int BPF_PROG(snapbak_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
    if (!is_task_tracked()) {
        return 0;
    }

    __u64 cgrp_id = bpf_get_current_cgroup_id();
    __u32 *net_allowed = bpf_map_lookup_elem(&net_policy_map, &cgrp_id);
    
    if (!net_allowed || *net_allowed == 0) {
        return -EACCES; // Network access explicitly denied for this Flatpak
    }

    return 0;
}

// Hook: socket_bind
SEC("lsm/socket_bind")
int BPF_PROG(snapbak_socket_bind, struct socket *sock, struct sockaddr *address, int addrlen)
{
    if (!is_task_tracked()) {
        return 0;
    }

    __u64 cgrp_id = bpf_get_current_cgroup_id();
    __u32 *net_allowed = bpf_map_lookup_elem(&net_policy_map, &cgrp_id);
    
    if (!net_allowed || *net_allowed == 0) {
        return -EACCES; // Network bind denied
    }

    return 0;
}

// Hook: task_alloc
// Tracks child processes spawned by tracked Flatpaks
SEC("lsm/task_alloc")
int BPF_PROG(snapbak_task_alloc, struct task_struct *task, unsigned long clone_flags)
{
    if (!is_task_tracked()) {
        return 0;
    }

    // If the parent is tracked, track the child TGID as well
    __u32 child_tgid = BPF_CORE_READ(task, tgid);
    __u32 val = 1;
    bpf_map_update_elem(&tracked_processes, &child_tgid, &val, BPF_ANY);

    return 0;
}

// Hook: task_free
// Cleans up tracked PID when the process dies
SEC("lsm/task_free")
int BPF_PROG(snapbak_task_free, struct task_struct *task)
{
    __u32 tgid = BPF_CORE_READ(task, tgid);
    bpf_map_delete_elem(&tracked_processes, &tgid);
    return 0;
}
