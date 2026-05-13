package snapbak

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"

	"github.com/godbus/dbus/v5"
	"github.com/snapcore/snapd/interfaces/prompting"
	"github.com/snapcore/snapd/overlord/ifacestate"
	"github.com/snapcore/snapd/overlord/snapbak/loader"
	"github.com/snapcore/snapd/overlord/state"
	"gopkg.in/tomb.v2"
)

type Manager struct {
	state     *state.State
	ifaceMgr  *ifacestate.InterfaceManager
	runner    *state.TaskRunner
	tomb      tomb.Tomb
	conn      *dbus.Conn
	bpfLoader *loader.BpfLoader
	policyMgr *loader.PolicyManager
}

// Manager returns a new snapbak manager.
func NewManager(s *state.State, runner *state.TaskRunner, ifaceMgr *ifacestate.InterfaceManager) (*Manager, error) {
	return &Manager{
		state:    s,
		runner:   runner,
		ifaceMgr: ifaceMgr,
	}, nil
}

// StartUp initializes the manager and starts the D-Bus listener.
func (m *Manager) StartUp() error {
	var err error
	m.bpfLoader, err = loader.NewBpfLoader()
	if err != nil {
		log.Printf("snapbak: Failed to load eBPF MACL enforcer: %v", err)
	} else {
		m.policyMgr = loader.NewPolicyManager(m.bpfLoader)
		log.Printf("snapbak: eBPF MACL enforcer loaded successfully")
	}

	m.tomb.Go(m.runListener)
	m.tomb.Go(m.runTrackListener)
	
	m.runner.AddHandler("flatpak-install", m.doFlatpakInstall, nil)
	m.runner.AddHandler("flatpak-remove", m.doFlatpakRemove, nil)
	return nil
}

func (m *Manager) doFlatpakInstall(t *state.Task, _ *tomb.Tomb) error {
	var name string
	t.State().Lock()
	t.Get("flatpak-name", &name)
	t.State().Unlock()

	log.Printf("snapbak: Delegating installation of flatpak %s to Broker Daemon over Unix socket...", name)

	socketPath := os.Getenv("SNAPBAK_SOCKET_PATH")
	if socketPath == "" {
		socketPath = "/var/snap/snapbak-bridge/common/snapbak.socket" // Fallback for dev
	}

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		log.Printf("snapbak: Failed to connect to broker daemon: %v", err)
		return fmt.Errorf("cannot connect to snapbak broker: %v", err)
	}
	defer conn.Close()

	payload := fmt.Sprintf(`{"action":"install", "snap":"%s"}`, name)
	_, err = conn.Write([]byte(payload))
	if err != nil {
		log.Printf("snapbak: Failed to send payload to broker: %v", err)
		return fmt.Errorf("cannot send install request to broker: %v", err)
	}

	// Read the broker's response
	var resp struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		log.Printf("snapbak: Failed to read broker response: %v", err)
		return fmt.Errorf("cannot read broker response: %v", err)
	}

	if resp.Status != "ok" {
		log.Printf("snapbak: Broker reported failure: %s", resp.Message)
		return fmt.Errorf("flatpak install failed: %s", resp.Message)
	}

	log.Printf("snapbak: Successfully installed flatpak %s via broker: %s", name, resp.Message)
	return nil
}

func (m *Manager) doFlatpakRemove(t *state.Task, _ *tomb.Tomb) error {
	var name string
	t.State().Lock()
	t.Get("flatpak-name", &name)
	t.State().Unlock()

	log.Printf("snapbak: Delegating removal of flatpak %s to Broker Daemon over Unix socket...", name)

	socketPath := os.Getenv("SNAPBAK_SOCKET_PATH")
	if socketPath == "" {
		socketPath = "/var/snap/snapbak-bridge/common/snapbak.socket"
	}

	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		log.Printf("snapbak: Failed to connect to broker daemon: %v", err)
		return fmt.Errorf("cannot connect to snapbak broker: %v", err)
	}
	defer conn.Close()

	payload := fmt.Sprintf(`{"action":"remove", "snap":"%s"}`, name)
	_, err = conn.Write([]byte(payload))
	if err != nil {
		log.Printf("snapbak: Failed to send payload to broker: %v", err)
		return fmt.Errorf("cannot send remove request to broker: %v", err)
	}

	// Read the broker's response
	var resp struct {
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		log.Printf("snapbak: Failed to read broker response: %v", err)
		return fmt.Errorf("cannot read broker response: %v", err)
	}

	if resp.Status != "ok" {
		log.Printf("snapbak: Broker reported failure: %s", resp.Message)
		return fmt.Errorf("flatpak remove failed: %s", resp.Message)
	}

	log.Printf("snapbak: Successfully removed flatpak %s via broker", name)
	return nil
}

// Ensure implements state.StateManager.
func (m *Manager) Ensure() error {
	return nil
}

const (
	portalBusName    = "org.freedesktop.impl.portal.desktop.snapbak"
	portalObjectPath = "/org/freedesktop/portal/desktop"
)

func (m *Manager) runListener() error {
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		log.Printf("snapbak: Failed to connect to session bus: %v", err)
		return err
	}
	m.conn = conn

	reply, err := conn.RequestName(portalBusName, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		log.Printf("snapbak: Failed to request name %s", portalBusName)
		return err
	}

	err = conn.Export(m, portalObjectPath, "org.freedesktop.impl.portal.Access")
	if err != nil {
		log.Printf("snapbak: Failed to export Access interface: %v", err)
		return err
	}

	err = conn.Export(m, portalObjectPath, "org.freedesktop.impl.portal.FileChooser")
	if err != nil {
		log.Printf("snapbak: Failed to export FileChooser interface: %v", err)
		return err
	}

	log.Printf("snapbak: successfully started D-Bus portal listener")

	<-m.tomb.Dying()
	conn.Close()
	return nil
}

func (m *Manager) runTrackListener() error {
	socketPath := os.Getenv("SNAPBAK_TRACK_SOCKET_PATH")
	if socketPath == "" {
		socketPath = "/var/snap/snapbak-bridge/common/snapbak-track.socket"
	}
	os.Remove(socketPath)

	l, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Printf("snapbak: Failed to start track socket listener: %v", err)
		return err
	}
	defer l.Close()

	log.Printf("snapbak: Tracking socket listening on %s", socketPath)

	for {
		conn, err := l.Accept()
		if err != nil {
			select {
			case <-m.tomb.Dying():
				return nil
			default:
				continue
			}
		}

		go func(c net.Conn) {
			defer c.Close()
			var msg struct {
				Action string `json:"action"`
				PID    uint32 `json:"pid"`
				Cgroup uint64 `json:"cgroup"`
			}
			if err := json.NewDecoder(c).Decode(&msg); err == nil && msg.Action == "track" {
				if m.bpfLoader != nil {
					m.bpfLoader.TrackApp(msg.Cgroup, msg.PID)
				}
				
				// Persist this tracking state
				m.state.Lock()
				m.state.Set("snapbak-tracked-pid", msg.PID)
				m.state.Set("snapbak-tracked-cgroup", msg.Cgroup)
				m.state.Unlock()
			}
		}(conn)
	}
}

// AccessDialog implements org.freedesktop.impl.portal.Access.AccessDialog
func (m *Manager) AccessDialog(handle dbus.ObjectPath, appID string, parentWindow string, title string, subtitle string, body string, options map[string]dbus.Variant) (uint32, map[string]dbus.Variant, *dbus.Error) {
	log.Printf("snapbak: Received AccessDialog request for app %s", appID)

	reqMgr := m.ifaceMgr.InterfacesRequestsManager()
	if reqMgr == nil {
		log.Printf("snapbak: InterfacesRequestsManager is nil")
		return 1, map[string]dbus.Variant{}, nil
	}

	// Fake UID 1000 for local user. In reality, extract from D-Bus connection.
	uid := uint32(1000)
	pid := int32(1234)
	cgroup := "/system.slice/flatpak-" + appID

	// Call snapd's internal prompting API
	outcome, err := reqMgr.Ask(uid, "camera", "flatpak-"+appID, pid, cgroup, m.tomb.Dying())
	if err != nil {
		log.Printf("snapbak: Ask failed: %v", err)
		return 1, map[string]dbus.Variant{}, nil
	}

	if outcome != prompting.OutcomeAllow {
		log.Printf("snapbak: Access denied by user")
		return 1, map[string]dbus.Variant{}, nil
	}

	log.Printf("snapbak: Access granted! Updating eBPF Maps...")
	// Update eBPF maps to allow access
	if m.policyMgr != nil {
		var cgroupId uint64
		m.state.Lock()
		m.state.Get("snapbak-tracked-cgroup", &cgroupId)
		m.state.Unlock()
		m.policyMgr.AllowPath(cgroupId, "/home/rob", 3) // Read-Write
	}
	return 0, map[string]dbus.Variant{}, nil
}

// OpenFile implements org.freedesktop.impl.portal.FileChooser.OpenFile
func (m *Manager) OpenFile(handle dbus.ObjectPath, appID string, parentWindow string, title string, options map[string]dbus.Variant) (uint32, map[string]dbus.Variant, *dbus.Error) {
	log.Printf("snapbak: Received OpenFile request for app %s", appID)

	reqMgr := m.ifaceMgr.InterfacesRequestsManager()
	if reqMgr == nil {
		return 1, map[string]dbus.Variant{}, nil
	}

	uid := uint32(1000)
	pid := int32(1234)
	cgroup := "/system.slice/flatpak-" + appID

	// Use "home" interface for FileChooser proxy
	outcome, err := reqMgr.Ask(uid, "home", "flatpak-"+appID, pid, cgroup, m.tomb.Dying())
	if err != nil || outcome != prompting.OutcomeAllow {
		return 1, map[string]dbus.Variant{}, nil
	}

	log.Printf("snapbak: FileChooser access granted! Updating eBPF Maps...")
	if m.policyMgr != nil {
		var cgroupId uint64
		m.state.Lock()
		m.state.Get("snapbak-tracked-cgroup", &cgroupId)
		m.state.Unlock()
		m.policyMgr.AllowPath(cgroupId, "/home/rob", 1) // Read-Only
	}
	
	results := map[string]dbus.Variant{
		"uris": dbus.MakeVariant([]string{"file:///home/rob"}),
	}
	return 0, results, nil
}
