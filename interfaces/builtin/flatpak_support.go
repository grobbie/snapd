// -*- Mode: Go; indent-tabs-mode: t -*-

/*
 * Copyright (C) 2024 Snapbak Team
 */

package builtin

import (
	"github.com/snapcore/snapd/interfaces"
	"github.com/snapcore/snapd/interfaces/apparmor"
	"github.com/snapcore/snapd/interfaces/mount"
	"github.com/snapcore/snapd/interfaces/seccomp"
	"github.com/snapcore/snapd/osutil"
	"github.com/snapcore/snapd/snap"
)

const flatpakSupportSummary = `allows coordinated Flatpak mediation via a host daemon`

const flatpakSupportConnectedPlugAppArmor = `
# Description: Allow talking to the host-level Snapbak mediator for 
# coordinated Flatpak execution and nested sandboxing.

# Allow talking to the host mediator on the system bus
dbus (send, receive)
    bus=system
    path=/org/snapbak/Broker
    interface=org.snapbak.BrokerInterface
    member={RunApp,InstallApp,RemoveApp}
    peer=(label=unconfined),

# Allow receiving signals and replies from the mediator
dbus (receive)
    bus=system
    path=/org/snapbak/Broker
    interface=org.snapbak.BrokerInterface
    peer=(label=unconfined),

# Allow talking to Accounts service (required by Flatpak)
dbus (send, receive)
    bus=system
    interface=org.freedesktop.Accounts,

dbus (send, receive)
    bus=system
    path=/org/freedesktop/Accounts**,

# Allow talking to DBus properties (common requirement)
dbus (send, receive)
    bus=system
    interface=org.freedesktop.DBus.Properties,

# Allow bubblewrap's namespace creation and mounting
# (Mediated by the 'flatpak-support' interface)
capability sys_admin,
capability setuid,
capability setgid,
capability chown,
capability fsetid,
capability sys_chroot,
capability net_admin,
capability dac_override,
capability dac_read_search,
capability setpcap,

mount,
remount,
umount,
pivot_root,
userns,

# Required for bubblewrap namespace mapping
owner @{PROC}/self/uid_map w,
owner @{PROC}/self/gid_map w,
owner @{PROC}/self/setgroups w,

# Allow tracing child processes
ptrace (trace, read) peer=@{profile_name},

# Access to Flatpak metadata and configuration
/var/lib/flatpak/repo/config r,
/var/lib/flatpak/repo/state r,
/var/lib/flatpak/app/** r,
/etc/flatpak/** r,

# Required for bubblewrap
/proc/sys/kernel/overflowuid r,
/proc/sys/kernel/overflowgid r,

# Access to the host's document portal (for bind mounting)
/var/lib/snapd/hostfs/run/user/[0-9]*/doc/{,**} rw,
`

const flatpakSupportConnectedPlugSecComp = `
# Description: Allow syscalls needed for nested sandboxing (mediated by BPF)
unshare
setns
mount
umount
umount2
pivot_root
setuid
setgid
bpf
@network
`

type flatpakSupportInterface struct{}

func (iface *flatpakSupportInterface) Name() string {
	return "flatpak-support"
}

func (iface *flatpakSupportInterface) StaticInfo() interfaces.StaticInfo {
	return interfaces.StaticInfo{
		Summary:                 flatpakSupportSummary,
		ImplicitOnCore:          true,
		ImplicitOnClassic:       true,
		AppArmorUnconfinedPlugs: true,
	}
}

func (iface *flatpakSupportInterface) AppArmorConnectedPlug(spec *apparmor.Specification, plug *interfaces.ConnectedPlug, slot *interfaces.ConnectedSlot) error {
	spec.AddSnippet(flatpakSupportConnectedPlugAppArmor)
	// Enable unconfined mode for the profile to allow unprivileged user namespaces
	// on modern kernels (Ubuntu 24.04+). This is required for bubblewrap.
	_ = spec.SetUnconfinedEnabled()
	return nil
}

func (iface *flatpakSupportInterface) SecCompConnectedPlug(spec *seccomp.Specification, plug *interfaces.ConnectedPlug, slot *interfaces.ConnectedSlot) error {
	spec.AddSnippet(flatpakSupportConnectedPlugSecComp)
	return nil
}

func (iface *flatpakSupportInterface) MountConnectedPlug(spec *mount.Specification, plug *interfaces.ConnectedPlug, slot *interfaces.ConnectedSlot) error {
	// Provide access to the host's document portal structure.
	// We use a hardcoded UID 1000 for now to verify this solves the issue.
	// We use rbind to ensure the FUSE mount is correctly followed.
	spec.AddUserMountEntry(osutil.MountEntry{
		Name:    "/var/lib/snapd/hostfs/run/user/1000/doc",
		Dir:     "$XDG_RUNTIME_DIR/doc",
		Options: []string{"rbind", "rw", osutil.XSnapdIgnoreMissing()},
	})
	return nil
}

func (iface *flatpakSupportInterface) AutoConnect(plug *snap.PlugInfo, slot *snap.SlotInfo) bool {
	return true
}

func init() {
	registerIface(&flatpakSupportInterface{})
}
