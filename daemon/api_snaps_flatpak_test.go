package daemon_test

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/check.v1"

	"github.com/snapcore/snapd/overlord/snapbak"
	"github.com/snapcore/snapd/overlord/snapstate"
)

func (s *snapsSuite) TestFlatpakIntegration(c *check.C) {
	fmt.Println("\n--- STARTING FLATPAK END-TO-END INTEGRATION TEST HARNESS ---")

	// 1. Setup secure socket path for mocking the Bridging Snap Broker Daemon
	socketDir := c.MkDir()
	socketPath := filepath.Join(socketDir, "snapbak.socket")
	os.Setenv("SNAPBAK_SOCKET_PATH", socketPath)
	defer os.Unsetenv("SNAPBAK_SOCKET_PATH")

	trackSocketPath := filepath.Join(socketDir, "snapbak-track.socket")
	os.Setenv("SNAPBAK_TRACK_SOCKET_PATH", trackSocketPath)
	defer os.Unsetenv("SNAPBAK_TRACK_SOCKET_PATH")

	fmt.Printf("[Harness] Mocking Broker Daemon at %s\n", socketPath)
	l, err := net.Listen("unix", socketPath)
	c.Assert(err, check.IsNil)
	defer l.Close()

	payloadChan := make(chan string, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 1024)
		n, _ := conn.Read(buf)
		payloadChan <- string(buf[:n])
	}()

	// 2. Start mock snapd daemon
	fmt.Println("[Harness] Starting snapd Daemon (Mock)")
	d := s.daemonWithOverlordMockAndStore()
	// Register snapbak manager
	st := d.Overlord().State()
	runner := d.Overlord().TaskRunner()
	sbMgr, err := snapbak.NewManager(st, runner, nil)
	c.Assert(err, check.IsNil)
	d.Overlord().AddManager(runner)
	d.Overlord().AddManager(sbMgr)
	c.Assert(d.Overlord().StartUp(), check.IsNil)

	// 3. Dispatch the POST /v2/snaps REST request
	fmt.Println("[Harness] Sending POST /v2/snaps with 'flatpak: true'")
	buf := strings.NewReader(`{"action": "install", "snaps": ["org.mozilla.firefox"], "flatpak": true}`)
	req, err := http.NewRequest("POST", "/v2/snaps", buf)
	c.Assert(err, check.IsNil)
	req.Header.Set("Content-Type", "application/json")

	// We use the JSON helper from the test suite to execute the request
	rsp := s.jsonReq(c, req, nil, actionIsExpected)
	c.Check(rsp.Status, check.Equals, 202) // 202 Accepted (async)

	st.Lock()
	chg := st.Change(rsp.Change)
	c.Check(chg.Summary(), check.Equals, `Install Flatpaks [org.mozilla.firefox]`)
	st.Unlock()

	// 4. Verify Ghost Snap Creation
	fmt.Println("[Harness] Verifying Ghost Snap exists in snapd database")
	st.Lock()
	var snapst snapstate.SnapState
	err = snapstate.Get(st, "org.mozilla.firefox (flatpak)", &snapst)
	c.Assert(err, check.IsNil)
	c.Check(snapst.Active, check.Equals, true)
	st.Unlock()
	fmt.Println("[Harness] Success: Found 'org.mozilla.firefox (flatpak)' in state!")

	// 5. Execute tasks via Overlord
	fmt.Println("[Harness] Executing Overlord to process 'flatpak-install' task")
	err = d.Overlord().Settle(5 * time.Second)
	c.Assert(err, check.IsNil)

	// 6. Verify Proxy payload sent to Unix Socket
	select {
	case payload := <-payloadChan:
		fmt.Printf("[Harness] Success: Broker Daemon received proxy payload -> %s\n", payload)
		var m map[string]interface{}
		err := json.Unmarshal([]byte(payload), &m)
		c.Assert(err, check.IsNil)
		c.Check(m["action"], check.Equals, "install")
		c.Check(m["snap"], check.Equals, "org.mozilla.firefox")
	case <-time.After(2 * time.Second):
		c.Fatal("Broker daemon did not receive the socket payload")
	}

	// 7. Verify eBPF Tracking socket
	fmt.Println("[Harness] Simulating Broker Daemon sending 'track' payload for spawned Flatpak")
	trackSocket := os.Getenv("SNAPBAK_TRACK_SOCKET_PATH")
	tConn, err := net.DialTimeout("unix", trackSocket, 2*time.Second)
	c.Assert(err, check.IsNil)
	
	fakePid := uint32(5000)
	fakeCgroup := uint64(9999)
	trackPayload := fmt.Sprintf(`{"action":"track", "pid":%d, "cgroup":%d}`, fakePid, fakeCgroup)
	_, err = tConn.Write([]byte(trackPayload))
	c.Assert(err, check.IsNil)
	tConn.Close()

	// Wait briefly for the listener to process
	time.Sleep(100 * time.Millisecond)

	// Verify persistence in snapd state
	fmt.Println("[Harness] Verifying MACL persistence in snapd state")
	st.Lock()
	var trackedPid uint32
	var trackedCgroup uint64
	st.Get("snapbak-tracked-pid", &trackedPid)
	st.Get("snapbak-tracked-cgroup", &trackedCgroup)
	st.Unlock()

	c.Check(trackedPid, check.Equals, fakePid)
	c.Check(trackedCgroup, check.Equals, fakeCgroup)
	fmt.Println("[Harness] Success: PID and Cgroup securely persisted in snapd state for MACL enforcement!")

	fmt.Println("--- FLATPAK INTEGRATION TEST COMPLETED SUCCESSFULLY ---")
}
