package report

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"linspect/internal/analyzer"
	"linspect/internal/config"
	"linspect/internal/model"
)

func render(s *model.Snapshot) (string, *analyzer.Analysis) {
	cfg := config.Default()
	a := analyzer.Analyze(s, cfg)
	return Render(s, a, cfg), a
}

func failed() *model.Snapshot {
	e := model.Errf(model.ErrRead, "x")
	s := &model.Snapshot{}
	s.OS.Err, s.Host.Err, s.CPUInfo.Err, s.Blocks.Err, s.Filesystems.Err = e, e, e, e, e
	s.CPU.Err, s.Load.Err, s.Memory.Err, s.DiskIO.Err = e, e, e, e
	s.Interfaces.Err, s.NetStats.Err, s.Routes.Err, s.DNS.Err, s.Neighbors.Err, s.Connections.Err, s.Reach.Err = e, e, e, e, e, e, e
	s.Processes.Err, s.Services.Err, s.Ports.Err = e, e, e
	return s
}

// 모든 수집이 실패해도 목차가 완전한 보고서를 만들고 정상으로 표시하지 않는다.
func TestAllFailed(t *testing.T) {
	out, a := render(failed())
	for _, h := range []string{"1. Inspection Overview", "2. System Information", "3. Resource Information", "4. Network Information", "5. Process & Service", "6. Listening Ports", "7. Inspection Summary"} {
		if !strings.Contains(out, "\n## "+h+"\n") {
			t.Errorf("%s 없음", h)
		}
	}
	if strings.Contains(out, "NORMAL |") || a.Overall() != model.Failed {
		t.Error("실패를 정상으로 표시했습니다")
	}
	if !strings.Contains(out, "다이어그램을 생성하지 못했습니다") {
		t.Error("다이어그램 실패가 기록되지 않았습니다")
	}
}

func TestStatusPriority(t *testing.T) {
	s := failed()
	s.CPU = model.Result[model.CPUUsages]{Data: model.CPUUsages{Total: 90}}
	p := 80.0
	s.Filesystems = model.Result[[]model.Filesystem]{Data: []model.Filesystem{{Mount: "/", UsedPct: &p}, {Mount: "/snap", ReadOnlyImage: true, UsedPct: &p}}}
	_, a := render(s)
	if a.Of("CPU 사용률") != model.Critical || a.Of("디스크 /") != model.Warning || a.Of("디스크 /snap") != model.Skipped {
		t.Errorf("%+v", a.Findings)
	}
	if st, d := a.Category(analyzer.Resource); st != model.Critical || !strings.Contains(d, "부분 수집") {
		t.Error(st, d)
	}
	if st, _ := a.Category(analyzer.System); st != model.Failed {
		t.Error(st)
	}
}

func TestCellCannotBreakTable(t *testing.T) {
	s := failed()
	s.Processes = model.Result[model.Processes]{Data: model.Processes{Items: []model.Process{{PID: 1, Name: "a|b\n## x `c` <script>"}}}}
	out, _ := render(s)
	if strings.Contains(out, "\n## x") || strings.Contains(out, "<script>") || !strings.Contains(out, `a\|b ## x`) {
		t.Error("표가 깨집니다")
	}
}

func sampleNetwork() *model.Snapshot {
	s := failed()
	s.Host = model.Result[model.Host]{Data: model.Host{Hostname: `web"01#`}}
	ip := netip.MustParsePrefix
	s.Interfaces = model.Result[[]model.Interface]{Data: []model.Interface{
		{Name: "lo", Kind: "loopback", Up: true, Addrs: []netip.Prefix{ip("127.0.0.1/8")}},
		{Name: "br0", Kind: "bridge", Up: true, Oper: "up", Addrs: []netip.Prefix{ip("10.0.0.5/24"), ip("fe80::1/64")}},
		{Name: "eth0", Kind: "ethernet", Up: true, Oper: "up", Master: "br0"},
		{Name: "eth0.10", Kind: "vlan", Up: true, Oper: "up", Lower: []string{"eth0"}, Addrs: []netip.Prefix{ip("10.0.10.5/32")}},
		{Name: "veth1", Kind: "virtual", Up: true, Oper: "up", Master: "br0"},
		{Name: "tunl0", Kind: "virtual", Oper: "down"},
	}}
	s.Routes = model.Result[[]model.Route]{Data: []model.Route{{Dest: "default", Gateway: "10.0.0.1", Dev: "br0", Type: "unicast"}}}
	s.DNS = model.Result[model.DNS]{Data: model.DNS{Servers: []string{"127.0.0.53"}, Upstream: []string{"10.0.0.2"}}}
	return s
}

func TestMermaid(t *testing.T) {
	code, err := mermaid(sampleNetwork())
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"web#quot;01#35;", "10.0.0.0/24", `---|"구성원"|`, `---|"VLAN"|`, `-->|"기본 경로"|`, "10.0.0.2"} {
		if !strings.Contains(code, w) {
			t.Errorf("%q 없음\n%s", w, code)
		}
	}
	for _, w := range []string{"127.0.0", "fe80", "veth1", "tunl0"} {
		if strings.Contains(code, w) {
			t.Errorf("%q가 포함되었습니다\n%s", w, code)
		}
	}
	if p := os.Getenv("MERMAID_OUT"); p != "" {
		os.WriteFile(p, []byte(code), 0o644)
	}
}

func TestWriteNeverOverwrites(t *testing.T) {
	base := filepath.Join(t.TempDir(), "reports")
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.Local)
	seen := map[string]bool{}
	for _, c := range []string{"a", "b", "c"} {
		p, err := Write(base, at, c)
		if err != nil || seen[p] {
			t.Fatal(p, err)
		}
		seen[p] = true
	}
	if b, _ := os.ReadFile(filepath.Join(base, "2026-01-02_03-04-05", "inspection.md")); string(b) != "a" {
		t.Errorf("%s", b)
	}
}

func TestFormat(t *testing.T) {
	for n, w := range map[uint64]string{0: "0", 999: "999", 1000: "1,000", 1234567: "1,234,567"} {
		if comma(n) != w {
			t.Error(comma(n), w)
		}
	}
	if size(1536) != "1.5 KiB" {
		t.Error(size(1536))
	}
}
