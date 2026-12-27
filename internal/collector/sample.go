package collector

import (
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"linspect/internal/model"
)

// sample은 누적 카운터의 한 시점 값이다. 두 시점의 차이로 사용률과 변화량을 구한다.
type sample struct {
	cpu     map[string][]uint64
	cpuKeys []string
	cpuErr  error

	disk     map[string][]uint64
	diskKeys []string
	diskAt   time.Time
	diskErr  error

	net     map[string]model.NetCounters
	netKeys []string
	netAt   time.Time
	netErr  error

	procs   map[int]procStat
	procAt  time.Time
	procErr error
}

func (c *Collector) takeSample() *sample {
	s := &sample{}
	s.procAt = time.Now()
	s.procs, s.procErr = c.procStats()

	s.diskAt = time.Now()
	if text, err := c.read("/proc/diskstats"); err != nil {
		s.diskErr = err
	} else {
		s.disk, s.diskKeys, s.diskErr = parseDiskstats(text)
	}
	s.netAt = time.Now()
	if text, err := c.read("/proc/net/dev"); err != nil {
		s.netErr = err
	} else {
		s.net, s.netKeys, s.netErr = parseNetDev(text)
	}
	if text, err := c.read("/proc/stat"); err != nil {
		s.cpuErr = err
	} else {
		s.cpu, s.cpuKeys, s.cpuErr = parseStat(text)
	}
	return s
}

func parseStat(text string) (map[string][]uint64, []string, error) {
	out := map[string][]uint64{}
	var keys []string
	for _, l := range lines(text) {
		f := strings.Fields(l)
		if !strings.HasPrefix(f[0], "cpu") {
			continue
		}
		v, err := parseUints(f[1:])
		if err != nil || len(v) < 5 {
			return nil, nil, parseErr("/proc/stat: %q", l)
		}
		out[f[0]] = v
		keys = append(keys, f[0])
	}
	if out["cpu"] == nil {
		return nil, nil, parseErr("/proc/stat에 cpu 항목이 없습니다")
	}
	return out, keys, nil
}

// busyPct는 idle과 iowait를 제외한 비율이다. guest는 user에 포함되어 있으므로 더하지 않는다.
func busyPct(a, b []uint64) (float64, bool) {
	var total, idle float64
	for i := 0; i < len(b) && i < len(a) && i < 8; i++ {
		d := float64(b[i]) - float64(a[i])
		if d < 0 { // iowait는 커널 특성상 감소할 수 있다
			d = 0
		}
		total += d
		if i == 3 || i == 4 {
			idle += d
		}
	}
	if total == 0 {
		return 0, false
	}
	return (total - idle) / total * 100, true
}

func cpuUsage(r *model.Result[model.CPUUsages], a, b *sample) error {
	if a.cpuErr != nil {
		return a.cpuErr
	}
	if b.cpuErr != nil {
		return b.cpuErr
	}
	total, ok := busyPct(a.cpu["cpu"], b.cpu["cpu"])
	if !ok {
		return parseErr("측정 간격 동안 CPU 카운터가 변하지 않았습니다")
	}
	r.Data.Total = total
	r.Data.Interval = b.netAt.Sub(a.netAt)
	for _, k := range b.cpuKeys {
		if k == "cpu" {
			continue
		}
		if p, ok := busyPct(a.cpu[k], b.cpu[k]); ok {
			r.Data.Cores = append(r.Data.Cores, model.CPUUsage{Name: k, Pct: p})
		} else {
			r.Partial = append(r.Partial, model.Errf(model.ErrRead, k+" 사용률"))
		}
	}
	return nil
}

func parseDiskstats(text string) (map[string][]uint64, []string, error) {
	out := map[string][]uint64{}
	var keys []string
	for _, l := range lines(text) {
		f := strings.Fields(l)
		if len(f) < 14 {
			return nil, nil, parseErr("/proc/diskstats: %q", l)
		}
		v, err := parseUints(f[3:14])
		if err != nil {
			return nil, nil, parseErr("/proc/diskstats: %q", l)
		}
		out[f[2]] = v
		keys = append(keys, f[2])
	}
	return out, keys, nil
}

func (c *Collector) diskIO(r *model.Result[model.DiskIOs], a, b *sample) error {
	if a.diskErr != nil {
		return a.diskErr
	}
	if b.diskErr != nil {
		return b.diskErr
	}
	iv := b.diskAt.Sub(a.diskAt)
	r.Data.Interval = iv
	for _, k := range b.diskKeys {
		if strings.HasPrefix(k, "loop") || strings.HasPrefix(k, "ram") || strings.HasPrefix(k, "zram") ||
			c.exists("/sys/class/block/"+k+"/partition") || c.readTrim("/sys/class/block/"+k+"/size") == "0" {
			continue
		}
		x, y := a.disk[k], b.disk[k]
		if x == nil {
			continue
		}
		d := make([]float64, len(y))
		reset := false
		for i := range y {
			if i == 8 { // 진행 중인 요청 수는 누적값이 아니다
				continue
			}
			if y[i] < x[i] {
				reset = true
			}
			d[i] = float64(y[i]-x[i]) / iv.Seconds()
		}
		if reset {
			r.Partial = append(r.Partial, model.Errf(model.ErrRead, k+" 카운터가 측정 중 초기화되었습니다"))
			continue
		}
		r.Data.Disks = append(r.Data.Disks, model.DiskIO{
			Name: k, ReadIOPS: d[0], ReadBps: d[2] * 512, WriteIOPS: d[4], WriteBps: d[6] * 512,
			BusyPct: min(d[9]/10, 100), // ms/s → %
		})
	}
	return nil
}

func parseNetDev(text string) (map[string]model.NetCounters, []string, error) {
	out := map[string]model.NetCounters{}
	var keys []string
	for i, l := range lines(text) {
		if i < 2 {
			continue
		}
		name, rest, ok := strings.Cut(l, ":")
		v, err := parseUints(strings.Fields(rest))
		if !ok || err != nil || len(v) < 16 {
			return nil, nil, parseErr("/proc/net/dev: %q", l)
		}
		name = strings.TrimSpace(name)
		out[name] = model.NetCounters{
			RxBytes: v[0], RxPackets: v[1], RxErrors: v[2], RxDrops: v[3],
			TxBytes: v[8], TxPackets: v[9], TxErrors: v[10], TxDrops: v[11],
		}
		keys = append(keys, name)
	}
	return out, keys, nil
}

func netStats(r *model.Result[model.NetStats], a, b *sample) error {
	if b.netErr != nil {
		return b.netErr
	}
	r.Data.Interval = b.netAt.Sub(a.netAt)
	for _, k := range b.netKeys {
		y := b.net[k]
		st := model.NetStat{Name: k, Total: y}
		if x, ok := a.net[k]; ok {
			d := model.NetCounters{
				RxBytes: y.RxBytes - x.RxBytes, RxPackets: y.RxPackets - x.RxPackets,
				RxErrors: y.RxErrors - x.RxErrors, RxDrops: y.RxDrops - x.RxDrops,
				TxBytes: y.TxBytes - x.TxBytes, TxPackets: y.TxPackets - x.TxPackets,
				TxErrors: y.TxErrors - x.TxErrors, TxDrops: y.TxDrops - x.TxDrops,
			}
			decreased := y.RxBytes < x.RxBytes || y.RxPackets < x.RxPackets || y.RxErrors < x.RxErrors || y.RxDrops < x.RxDrops ||
				y.TxBytes < x.TxBytes || y.TxPackets < x.TxPackets || y.TxErrors < x.TxErrors || y.TxDrops < x.TxDrops
			if !decreased {
				st.Delta = &d
			}
		}
		if st.Delta == nil {
			r.Partial = append(r.Partial, model.Errf(model.ErrRead, k+" 변화량(카운터 초기화 또는 측정 중 추가된 인터페이스)"))
		}
		r.Data.Items = append(r.Data.Items, st)
	}
	return nil
}

type procStat struct {
	comm    string
	flags   uint64
	ticks   uint64 // utime + stime
	start   uint64
	vsz     uint64
	rssPage uint64
}

const (
	userHZ     = 100        // /proc의 시간 단위. amd64, arm64 Linux에서 고정값이다
	pfKthread  = 0x00200000 // 커널 스레드 플래그
	statFields = 22         // comm 이후 필요한 필드 수
)

// parseProcStat은 comm에 공백이나 괄호가 들어갈 수 있으므로 마지막 ')'를 기준으로 나눈다.
func parseProcStat(s string) (procStat, error) {
	i, j := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
	if i < 0 || j < i {
		return procStat{}, parseErr("/proc/PID/stat: %q", s)
	}
	f := strings.Fields(s[j+1:])
	if len(f) < statFields {
		return procStat{}, parseErr("/proc/PID/stat: %q", s)
	}
	v, err := parseUints([]string{f[6], f[11], f[12], f[19], f[20], f[21]})
	if err != nil {
		return procStat{}, parseErr("/proc/PID/stat: %v", err)
	}
	return procStat{s[i+1 : j], v[0], v[1] + v[2], v[3], v[4], v[5]}, nil
}

func (c *Collector) pids() ([]int, error) {
	es, err := os.ReadDir(c.path("/proc"))
	if err != nil {
		return nil, err
	}
	var out []int
	for _, e := range es {
		if n, err := strconv.Atoi(e.Name()); err == nil {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out, nil
}

func (c *Collector) procStats() (map[int]procStat, error) {
	pids, err := c.pids()
	if err != nil {
		return nil, err
	}
	out := map[int]procStat{}
	for _, pid := range pids {
		text, err := c.read("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil {
			continue // 목록을 읽은 뒤 종료된 프로세스
		}
		p, err := parseProcStat(text)
		if err != nil {
			return nil, err
		}
		out[pid] = p
	}
	if len(out) == 0 {
		return nil, model.Errf(model.ErrRead, "읽을 수 있는 프로세스가 없습니다")
	}
	return out, nil
}

func (c *Collector) processes(r *model.Result[model.Processes], a, b *sample) error {
	if b.procErr != nil {
		return b.procErr
	}
	var memTotal uint64
	var mem model.Result[model.Memory]
	if err := c.memory(&mem); err == nil {
		memTotal = mem.Data.Total
	} else {
		r.Partial = append(r.Partial, model.Errf(model.ErrRead, "전체 메모리를 알 수 없어 메모리 사용률을 계산하지 못했습니다"))
	}
	users := c.users()
	iv := b.procAt.Sub(a.procAt)
	r.Data.Interval = iv
	page := uint64(os.Getpagesize())
	gone := 0
	for pid, p := range b.procs {
		if p.flags&pfKthread != 0 {
			r.Data.KernelThreads++
			continue
		}
		dir := "/proc/" + strconv.Itoa(pid)
		status, err := c.read(dir + "/status")
		if err != nil {
			gone++
			continue
		}
		out := model.Process{PID: pid, Name: p.comm, VSZ: p.vsz, RSS: p.rssPage * page}
		for _, l := range lines(status) {
			if v, ok := strings.CutPrefix(l, "Uid:"); ok {
				if f := strings.Fields(v); len(f) >= 2 { // 두 번째 값이 유효 사용자(EUID)
					out.User = f[1]
					if n, ok := users[f[1]]; ok {
						out.User = n
					}
				}
			}
		}
		// 인자에는 비밀번호나 토큰이 들어 있을 수 있으므로 실행 파일(argv[0])만 남긴다.
		if cmd, err := c.read(dir + "/cmdline"); err == nil {
			out.Exe, _, _ = strings.Cut(cmd, "\x00")
			// 프로세스 제목을 바꾼 프로그램(nginx 등)은 전체가 argv[0]에 들어 있다.
			out.Exe, _, _ = strings.Cut(out.Exe, " ")
			out.Exe = strings.TrimSuffix(out.Exe, ":")
		}
		if x, ok := a.procs[pid]; ok && x.start == p.start && p.ticks >= x.ticks && iv > 0 {
			v := float64(p.ticks-x.ticks) / userHZ / iv.Seconds() * 100
			out.CPUPct = &v
		}
		if memTotal > 0 {
			v := float64(out.RSS) / float64(memTotal) * 100
			out.MemPct = &v
		}
		r.Data.Items = append(r.Data.Items, out)
	}
	slices.SortFunc(r.Data.Items, func(x, y model.Process) int {
		cx, cy := -1.0, -1.0
		if x.CPUPct != nil {
			cx = *x.CPUPct
		}
		if y.CPUPct != nil {
			cy = *y.CPUPct
		}
		switch {
		case cx != cy:
			if cx > cy {
				return -1
			}
			return 1
		case x.RSS != y.RSS:
			if x.RSS > y.RSS {
				return -1
			}
			return 1
		}
		return x.PID - y.PID
	})
	if gone > 0 {
		r.Notes = append(r.Notes, "수집 중 종료된 프로세스 "+strconv.Itoa(gone)+"개는 제외했습니다.")
	}
	// PID 1은 항상 존재하므로 보이지 않으면 hidepid로 다른 사용자의 프로세스가 숨겨진 것이다.
	if _, ok := b.procs[1]; !ok {
		r.Partial = append(r.Partial, model.Errf(model.ErrPermission, "/proc hidepid 설정으로 다른 사용자의 프로세스를 볼 수 없습니다"))
	}
	return nil
}

func (c *Collector) users() map[string]string {
	out := map[string]string{}
	text, _ := c.read("/etc/passwd")
	for _, l := range lines(text) {
		if f := strings.Split(l, ":"); len(f) >= 3 {
			if _, dup := out[f[2]]; !dup {
				out[f[2]] = f[0]
			}
		}
	}
	return out
}
