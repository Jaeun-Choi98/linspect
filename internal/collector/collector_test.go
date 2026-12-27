package collector

import (
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"linspect/internal/config"
	"linspect/internal/model"
	"linspect/internal/runner"
)

type fakeRun map[runner.ID]func(args []string) (string, error)

func (f fakeRun) Run(id runner.ID, args ...string) (string, error) {
	if fn := f[id]; fn != nil {
		return fn(args)
	}
	return "", model.Errf(model.ErrMissing, "테스트")
}

func text(s string) func([]string) (string, error) {
	return func([]string) (string, error) { return s, nil }
}

func newTest(t *testing.T, files map[string]string, run fakeRun) *Collector {
	t.Helper()
	root := t.TempDir()
	for p, s := range files {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cfg := config.Default()
	cfg.Interval = time.Millisecond
	cfg.Timeout = 50 * time.Millisecond
	return &Collector{
		root: root, run: run, cfg: cfg, log: io.Discard,
		statfs: func(string) (fsStat, error) { return fsStat{100, 20, 10, 10, 5}, nil },
		addrs:  func() (map[string][]netip.Prefix, error) { return nil, nil },
		arch:   func() (string, error) { return "x86_64", nil },
	}
}

func TestOSFamily(t *testing.T) {
	for _, tc := range []struct {
		release, family string
	}{
		{"ID=ubuntu\nVERSION_ID=\"22.04\"", "Ubuntu"},
		{"ID=\"rocky\"\nID_LIKE=\"rhel centos fedora\"", "RHEL 계열"},
		{"ID=\"rhel\"\nID_LIKE=\"fedora\"", "RHEL 계열"},
		{"ID=debian", ""},
		{"ID=linuxmint\nID_LIKE=\"ubuntu debian\"", ""},
	} {
		c := newTest(t, map[string]string{"etc/os-release": tc.release}, nil)
		var r model.Result[model.OS]
		if err := c.osInfo(&r); err != nil || r.Data.Family != tc.family || r.Data.Supported != (tc.family != "") {
			t.Errorf("%q: %+v, %v", tc.release, r.Data, err)
		}
	}
}

// 아무 정보도 없는 환경에서도 끝까지 진행하고, 실패를 정상값으로 만들지 않아야 한다.
func TestCollectEmptyRoot(t *testing.T) {
	s := newTest(t, nil, nil).Collect()
	for name, err := range map[string]*model.CollectError{
		"OS": s.OS.Err, "CPUInfo": s.CPUInfo.Err, "Blocks": s.Blocks.Err, "Filesystems": s.Filesystems.Err,
		"CPU": s.CPU.Err, "Load": s.Load.Err, "Memory": s.Memory.Err, "DiskIO": s.DiskIO.Err,
		"Interfaces": s.Interfaces.Err, "NetStats": s.NetStats.Err, "Routes": s.Routes.Err, "DNS": s.DNS.Err,
		"Neighbors": s.Neighbors.Err, "Connections": s.Connections.Err, "Reach": s.Reach.Err,
		"Processes": s.Processes.Err, "Services": s.Services.Err, "Ports": s.Ports.Err,
	} {
		if err == nil {
			t.Errorf("%s: 오류가 기록되지 않았습니다", name)
		}
	}
	if len(s.Host.Partial) != 3 {
		t.Errorf("Host.Partial = %v", s.Host.Partial)
	}
}

func TestCollectRecoversPanic(t *testing.T) {
	var r model.Result[int]
	collect(&r, func(*model.Result[int]) error { panic("x") })
	if r.Err == nil || r.Err.Kind != model.ErrParse {
		t.Fatal(r.Err)
	}
}

func TestBusyPct(t *testing.T) {
	// user nice system idle iowait irq softirq steal guest
	a := []uint64{100, 0, 100, 800, 0, 0, 0, 0, 50}
	b := []uint64{120, 0, 110, 860, 10, 0, 0, 0, 70}
	if v, ok := busyPct(a, b); !ok || v != 30 {
		t.Fatal(v, ok)
	}
	if _, ok := busyPct(a, a); ok {
		t.Fatal("변화가 없으면 사용률을 만들면 안 됩니다")
	}
}

func TestParseProcStat(t *testing.T) {
	p, err := parseProcStat("42 (a) b (c) S 1 42 42 0 -1 4194304 1 0 0 0 7 3 0 0 20 0 1 0 999 8192 5 0 0 0")
	if err != nil {
		t.Fatal(err)
	}
	if p.comm != "a) b (c" || p.ticks != 10 || p.start != 999 || p.vsz != 8192 || p.rssPage != 5 || p.flags != 4194304 {
		t.Fatalf("%+v", p)
	}
}

func TestNetStatsCounterReset(t *testing.T) {
	a := &sample{net: map[string]model.NetCounters{"eth0": {RxBytes: 100}, "eth1": {RxBytes: 100}}, netAt: time.Now()}
	b := &sample{net: map[string]model.NetCounters{"eth0": {RxBytes: 150}, "eth1": {RxBytes: 5}}, netKeys: []string{"eth0", "eth1"}, netAt: a.netAt.Add(time.Second)}
	var r model.Result[model.NetStats]
	if err := netStats(&r, a, b); err != nil {
		t.Fatal(err)
	}
	if d := r.Data.Items[0].Delta; d == nil || d.RxBytes != 50 {
		t.Error(d)
	}
	if r.Data.Items[1].Delta != nil || len(r.Partial) != 1 {
		t.Error("카운터가 초기화되면 변화량을 만들면 안 됩니다")
	}
}

func TestParseIPRoute(t *testing.T) {
	rs := parseIPRoute(`default proto static metric 100 \	nexthop via 10.0.0.1 dev eth0 weight 1 \	nexthop via 10.0.1.1 dev eth1 weight 1 
10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.5 metric 100 
default via inet6 fe80::1 dev eth2 
blackhole 192.0.2.0/24 
`, false)
	want := []model.Route{
		{Dest: "default", Gateway: "10.0.0.1", Dev: "eth0", Metric: "100", Type: "unicast"},
		{Dest: "default", Gateway: "10.0.1.1", Dev: "eth1", Metric: "100", Type: "unicast"},
		{Dest: "10.0.0.0/24", Dev: "eth0", Metric: "100", Type: "unicast"},
		{Dest: "default", Gateway: "fe80::1", Dev: "eth2", Type: "unicast"},
		{Dest: "192.0.2.0/24", Type: "blackhole"},
	}
	if !slices.Equal(rs, want) {
		t.Fatalf("%+v", rs)
	}
}

func TestParseProcRoute(t *testing.T) {
	rs, err := parseProcRoute("Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n" +
		"eth0 00000000 0100000A 0003 0 0 100 00000000 0 0 0\neth0 0000000A 00000000 0001 0 0 0 00FFFFFF 0 0 0\n")
	if err != nil {
		t.Fatal(err)
	}
	if rs[0].Dest != "default" || rs[0].Gateway != "10.0.0.1" || rs[1].Dest != "10.0.0.0/24" || rs[1].Gateway != "" {
		t.Fatalf("%+v", rs)
	}
}

func TestParseProcRoute6(t *testing.T) {
	z := strings.Repeat("0", 32)
	rs, err := parseProcRoute6(
		z + " 00 " + z + " 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003     eth0\n" +
			"ff000000000000000000000000000000 08 " + z + " 00 " + z + " 00000100 00000001 00000000 00000001     eth0\n")
	if err != nil {
		t.Fatal(err)
	}
	// ipv6_route의 주소는 네트워크 바이트 순서다.
	if len(rs) != 1 || rs[0].Dest != "default" || rs[0].Gateway != "fe80::1" || rs[0].Metric != "1024" {
		t.Fatalf("%+v", rs)
	}
}

func TestHexAddrPort(t *testing.T) {
	for in, want := range map[string]string{
		"0100007F:1F90":                         "127.0.0.1:8080",
		"00000000000000000000000001000000:0016": "[::1]:22",
	} {
		if got, err := hexAddrPort(in); err != nil || got.String() != want {
			t.Errorf("%s: %s, %v", in, got, err)
		}
	}
}

func TestParseNeigh(t *testing.T) {
	ns := parseNeigh("10.0.0.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n10.0.0.9 dev eth0  FAILED\nfe80::1 dev eth0 lladdr aa:bb:cc:dd:ee:00 router STALE\n")
	want := []model.Neighbor{{IP: "10.0.0.1", Dev: "eth0", MAC: "aa:bb:cc:dd:ee:ff", State: "REACHABLE"}, {IP: "10.0.0.9", Dev: "eth0", State: "FAILED"}, {IP: "fe80::1", Dev: "eth0", MAC: "aa:bb:cc:dd:ee:00", State: "STALE"}}
	if !slices.Equal(ns, want) {
		t.Fatalf("%+v", ns)
	}
}

func TestDNSUpstream(t *testing.T) {
	c := newTest(t, map[string]string{
		"etc/resolv.conf":                 "# c\nnameserver 127.0.0.53\nsearch a.local b.local\n",
		"run/systemd/resolve/resolv.conf": "nameserver 10.0.0.2\n",
	}, nil)
	var r model.Result[model.DNS]
	if err := c.dns(&r); err != nil || !slices.Equal(r.Data.Upstream, []string{"10.0.0.2"}) || len(r.Data.Search) != 2 {
		t.Fatalf("%+v %v", r.Data, err)
	}
}

const (
	unitFiles = "a.service enabled enabled\nb.service disabled enabled\ndbus.service alias -\nt@.service static -\nm.service masked enabled\n"
	unitList  = "a.service loaded active running A\n● gone.service not-found inactive dead gone.service\n"
)

func TestServices(t *testing.T) {
	show := func(args []string) (string, error) {
		if !slices.Equal(args, []string{"a.service", "b.service", "dbus.service", "gone.service", "m.service"}) {
			t.Errorf("요청 = %v", args)
		}
		return "MainPID=10\nId=a.service\nDescription=A = 1\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n\n" +
			"MainPID=0\nId=b.service\nDescription=B\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=disabled\n\n" +
			"MainPID=5\nId=dbus-broker.service\nDescription=D\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\n\n" +
			"MainPID=0\nId=gone.service\nDescription=gone.service\nLoadState=not-found\nActiveState=inactive\nSubState=dead\nUnitFileState=\n\n" +
			"MainPID=0\nId=m.service\nDescription=m.service\nLoadState=masked\nActiveState=inactive\nSubState=dead\nUnitFileState=masked\n", nil
	}
	c := newTest(t, map[string]string{"run/systemd/system/x": ""}, fakeRun{
		runner.UnitFiles: text(unitFiles), runner.Units: text(unitList), runner.ShowUnits: show})
	var r model.Result[[]model.Service]
	if err := c.services(&r); err != nil || len(r.Partial) > 0 {
		t.Fatal(err, r.Partial)
	}
	want := []model.Service{
		{Unit: "a.service", Description: "A = 1", Load: "loaded", Active: "active", Sub: "running", Enabled: "enabled", MainPID: 10},
		{Unit: "b.service", Description: "B", Load: "loaded", Active: "active", Sub: "running", Enabled: "disabled"},
		{Unit: "dbus.service", Description: "D", Load: "loaded", Active: "active", Sub: "running", Enabled: "alias", MainPID: 5},
		{Unit: "gone.service", Description: "gone.service", Load: "not-found", Active: "inactive", Sub: "dead"},
		{Unit: "m.service", Description: "m.service", Load: "masked", Active: "inactive", Sub: "dead", Enabled: "masked"},
		{Unit: "t@.service", Enabled: "static"},
	}
	if !slices.Equal(r.Data, want) {
		t.Fatalf("%+v", r.Data)
	}
}

func TestServicesShowFailureKeepsList(t *testing.T) {
	c := newTest(t, map[string]string{"run/systemd/system/x": ""}, fakeRun{
		runner.UnitFiles: text(unitFiles), runner.Units: text(unitList)})
	var r model.Result[[]model.Service]
	if err := c.services(&r); err != nil {
		t.Fatal(err)
	}
	if len(r.Partial) == 0 || r.Data[0].Active != "active" || r.Data[1].Active != "" {
		t.Fatalf("%v %+v", r.Partial, r.Data)
	}
}

const mounts = `1 0 8:1 / / rw - ext4 /dev/sda1 rw
2 1 8:1 /x /bind rw - ext4 /dev/sda1 rw
3 1 0:5 / /proc rw - proc proc rw
4 1 0:9 / /mnt/my\040nfs rw - nfs4 srv:/x rw
5 1 7:0 / /snap/a ro - squashfs /dev/loop0 ro
`

func TestFilesystems(t *testing.T) {
	c := newTest(t, map[string]string{"proc/self/mountinfo": mounts}, nil)
	c.statfs = func(p string) (fsStat, error) {
		if strings.Contains(p, "nfs") {
			time.Sleep(time.Second)
		}
		return fsStat{total: 1000, free: 300, avail: 200, files: 0}, nil
	}
	var r model.Result[[]model.Filesystem]
	if err := c.filesystems(&r); err != nil || len(r.Data) != 3 {
		t.Fatal(err, r.Data)
	}
	root, nfs, snap := r.Data[0], r.Data[1], r.Data[2]
	if root.Mount != "/" || root.Used != 700 || *root.UsedPct < 77.7 || *root.UsedPct > 77.8 || root.InodePct != nil {
		t.Errorf("%+v", root)
	}
	if nfs.Mount != "/mnt/my nfs" || nfs.Err == nil || nfs.Err.Kind != model.ErrTimeout {
		t.Errorf("%+v", nfs)
	}
	if !snap.ReadOnlyImage {
		t.Errorf("%+v", snap)
	}
}

func TestPortsOwner(t *testing.T) {
	head := "sl local_address rem_address st tx_queue tr tm->when retrnsmt uid timeout inode\n"
	c := newTest(t, map[string]string{
		"proc/net/tcp": head + "0: 00000000:0050 00000000:0000 0A 0:0 0:0 0 0 0 111 1\n" +
			"1: 00000000:0016 00000000:0000 0A 0:0 0:0 0 0 0 222 1\n" +
			"2: 0100007F:0050 0100007F:9999 01 0:0 0:0 0 0 0 333 1\n",
		"proc/net/udp": head + "0: 00000000:0035 00000000:0000 07 0:0 0:0 0 0 0 444 1\n",
		"proc/1/comm":  "nginx\n", "proc/1/fd/x": "",
	}, nil)
	if err := os.Symlink("socket:[111]", filepath.Join(c.root, "proc/1/fd/3")); err != nil {
		t.Fatal(err)
	}
	var r model.Result[[]model.Port]
	if err := c.ports(&r); err != nil || len(r.Data) != 3 {
		t.Fatal(err, r.Data)
	}
	if p := r.Data[1]; p.Port != 80 || !slices.Equal(p.PIDs, []int{1}) || p.Names[0] != "nginx" || p.OwnerErr != nil {
		t.Errorf("%+v", p)
	}
	if p := r.Data[0]; p.Port != 22 || p.OwnerErr == nil || p.OwnerErr.Kind != model.ErrNoData {
		t.Errorf("%+v", p)
	}
	if p := r.Data[2]; p.Proto != "udp" || p.Port != 53 {
		t.Errorf("%+v", p)
	}

	if os.Geteuid() == 0 {
		t.Skip("root는 권한 부족을 재현할 수 없습니다")
	}
	os.MkdirAll(filepath.Join(c.root, "proc/2/fd"), 0o755)
	os.Chmod(filepath.Join(c.root, "proc/2/fd"), 0)
	r = model.Result[[]model.Port]{}
	if err := c.ports(&r); err != nil || r.Data[0].OwnerErr.Kind != model.ErrPermission || len(r.Partial) != 1 {
		t.Errorf("%v %+v", err, r)
	}
}

func TestPingExitCodes(t *testing.T) {
	for code, unreachable := range map[int]bool{1: true, 2: false} {
		x := &runner.ExitError{Code: code}
		c := newTest(t, nil, fakeRun{runner.Ping: func([]string) (string, error) {
			return "", errors.Join(model.Errf(model.ErrExit, "ping"), x)
		}})
		got := c.reachOne(config.Target{Addr: netip.MustParseAddr("10.0.0.1")})
		if got.OK || (got.Err == nil) != unreachable {
			t.Errorf("%d: %+v", code, got)
		}
	}
}
