package collector

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"linspect/internal/model"
	"linspect/internal/runner"
)

func (c *Collector) osInfo(r *model.Result[model.OS]) error {
	text, err := c.read("/etc/os-release")
	if err != nil {
		text, err = c.read("/usr/lib/os-release")
	}
	if err != nil {
		return err
	}
	kv := map[string]string{}
	for _, l := range lines(text) {
		if k, v, ok := strings.Cut(l, "="); ok {
			kv[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	o := model.OS{Name: kv["PRETTY_NAME"], ID: kv["ID"], Version: kv["VERSION_ID"]}
	if o.ID == "" {
		return parseErr("os-release에 ID가 없습니다")
	}
	if o.Name == "" {
		o.Name = kv["NAME"]
	}
	rhel := []string{"rhel", "centos", "rocky", "almalinux", "ol"}
	switch {
	case o.ID == "ubuntu":
		o.Family = "Ubuntu"
	case slices.Contains(rhel, o.ID) || slices.Contains(strings.Fields(kv["ID_LIKE"]), "rhel"):
		o.Family = "RHEL 계열"
	}
	o.Supported = o.Family != ""
	r.Data = o
	return nil
}

func (c *Collector) host(r *model.Result[model.Host]) error {
	h := model.Host{
		Hostname: c.readTrim("/proc/sys/kernel/hostname"),
		Kernel:   c.readTrim("/proc/sys/kernel/osrelease"),
	}
	if h.Hostname == "" {
		r.Partial = append(r.Partial, model.Errf(model.ErrRead, "호스트명"))
	}
	if h.Kernel == "" {
		r.Partial = append(r.Partial, model.Errf(model.ErrRead, "커널 버전"))
	}
	var err error
	if h.Arch, err = c.arch(); err != nil {
		r.Partial = append(r.Partial, model.Errf(model.ErrRead, "아키텍처: "+err.Error()))
	}
	if f := strings.Fields(c.readTrim("/proc/uptime")); len(f) > 0 {
		if sec, err := strconv.ParseFloat(f[0], 64); err == nil {
			d := time.Duration(sec) * time.Second
			h.Uptime = &d
		}
	}
	if h.Uptime == nil {
		r.Partial = append(r.Partial, model.Errf(model.ErrRead, "가동 시간"))
	}
	r.Data = h
	return nil
}

func (c *Collector) cpuInfo(r *model.Result[model.CPUInfo]) error {
	text, err := c.read("/proc/cpuinfo")
	if err != nil {
		return err
	}
	var info model.CPUInfo
	cores := map[string]bool{}
	known := true
	for _, l := range lines(text) {
		k, v, _ := strings.Cut(l, ":")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		switch k {
		case "processor":
			info.Logical++
			dir := "/sys/devices/system/cpu/cpu" + v + "/topology/"
			pkg, core := c.readTrim(dir+"physical_package_id"), c.readTrim(dir+"core_id")
			if core == "" || core == "-1" {
				known = false
			}
			cores[pkg+"/"+core] = true
		case "model name":
			if info.Model == "" {
				info.Model = v
			}
		}
	}
	if info.Logical == 0 {
		return parseErr("/proc/cpuinfo에 processor 항목이 없습니다")
	}
	if known {
		n := len(cores)
		info.Physical = &n
	} else {
		r.Partial = append(r.Partial, model.Errf(model.ErrUnsupported, "CPU 물리 코어 수(토폴로지 정보 없음)"))
	}
	if info.Model == "" { // ARM은 cpuinfo에 모델명이 없다
		out, err := c.run.Run(runner.LsCPU)
		for _, l := range lines(out) {
			if k, v, ok := strings.Cut(l, ":"); ok && strings.TrimSpace(k) == "Model name" && strings.TrimSpace(v) != "-" {
				info.Model = strings.TrimSpace(v)
				break
			}
		}
		if err != nil {
			e := model.AsCollectError(err)
			r.Partial = append(r.Partial, model.Errf(e.Kind, "CPU 모델명: "+e.Msg))
		} else if info.Model == "" {
			r.Partial = append(r.Partial, model.Errf(model.ErrUnsupported, "시스템이 CPU 모델명을 제공하지 않습니다"))
		}
	}
	r.Data = info
	return nil
}

func (c *Collector) memory(r *model.Result[model.Memory]) error {
	text, err := c.read("/proc/meminfo")
	if err != nil {
		return err
	}
	kv := map[string]uint64{}
	for _, l := range lines(text) {
		k, v, _ := strings.Cut(l, ":")
		f := strings.Fields(v)
		if len(f) == 0 {
			continue
		}
		if n, err := strconv.ParseUint(f[0], 10, 64); err == nil {
			kv[k] = n * 1024
		}
	}
	m := model.Memory{Total: kv["MemTotal"], SwapTotal: kv["SwapTotal"], SwapFree: kv["SwapFree"]}
	_, okTotal := kv["SwapTotal"]
	_, okFree := kv["SwapFree"]
	if m.Total == 0 || !okTotal || !okFree {
		return parseErr("/proc/meminfo에 필요한 항목이 없습니다")
	}
	if a, ok := kv["MemAvailable"]; ok {
		m.Available = &a
	} else {
		r.Partial = append(r.Partial, model.Errf(model.ErrUnsupported, "커널이 MemAvailable을 제공하지 않아 사용률을 계산할 수 없습니다"))
	}
	r.Data = m
	return nil
}

func (c *Collector) load(r *model.Result[model.LoadAvg]) error {
	text, err := c.read("/proc/loadavg")
	if err != nil {
		return err
	}
	f := strings.Fields(text)
	if len(f) < 3 {
		return parseErr("/proc/loadavg: %q", text)
	}
	var v [3]float64
	for i := range v {
		if v[i], err = strconv.ParseFloat(f[i], 64); err != nil {
			return parseErr("/proc/loadavg: %q", text)
		}
	}
	r.Data = model.LoadAvg{L1: v[0], L5: v[1], L15: v[2]}
	return nil
}

type mount struct{ dev, root, point, fstype, source string }

func (c *Collector) mounts() ([]mount, error) {
	text, err := c.read("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	var out []mount
	unesc := strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`)
	for _, l := range lines(text) {
		left, right, ok := strings.Cut(l, " - ")
		a, b := strings.Fields(left), strings.Fields(right)
		if !ok || len(a) < 5 || len(b) < 2 {
			return nil, parseErr("mountinfo: %q", l)
		}
		out = append(out, mount{a[2], unesc.Replace(a[3]), unesc.Replace(a[4]), b[0], unesc.Replace(b[1])})
	}
	return out, nil
}

// 용량 개념이 없는 가상 파일시스템
var pseudoFS = map[string]bool{
	"autofs": true, "binfmt_misc": true, "bpf": true, "cgroup": true, "cgroup2": true,
	"configfs": true, "debugfs": true, "devpts": true, "devtmpfs": true, "efivarfs": true,
	"fusectl": true, "hugetlbfs": true, "mqueue": true, "nsfs": true, "proc": true,
	"pstore": true, "ramfs": true, "rpc_pipefs": true, "securityfs": true, "selinuxfs": true,
	"sysfs": true, "tracefs": true, "fuse.lxcfs": true, "fuse.gvfsd-fuse": true, "fuse.portal": true,
}

var imageFS = map[string]bool{"squashfs": true, "iso9660": true, "udf": true, "erofs": true}

type fsStat struct{ total, free, avail, files, filesFree uint64 }

func (c *Collector) filesystems(r *model.Result[[]model.Filesystem]) error {
	ms, err := c.mounts()
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	hidden := 0
	// 같은 장치가 여러 곳에 마운트되면 경로가 짧은 원래 마운트를 남긴다.
	slices.SortStableFunc(ms, func(a, b mount) int { return len(a.point) - len(b.point) })
	for _, m := range ms {
		if pseudoFS[m.fstype] {
			continue
		}
		// 컨테이너의 overlay는 호스트 파일시스템 용량을 중복해서 보여준다.
		if seen[m.dev] || (m.fstype == "overlay" && m.point != "/") {
			hidden++
			continue
		}
		seen[m.dev] = true
		f := model.Filesystem{Device: m.source, Mount: m.point, Type: m.fstype, ReadOnlyImage: imageFS[m.fstype]}
		st, err := c.statfsTimeout(m.point)
		switch {
		case err != nil:
			f.Err = model.AsCollectError(err)
		case st.total == 0:
			continue
		default:
			f.Total, f.Used, f.Avail = st.total, st.total-st.free, st.avail
			// df와 같은 방식: 예약 블록을 제외한 사용 가능 공간 기준
			if d := f.Used + f.Avail; d > 0 {
				p := float64(f.Used) / float64(d) * 100
				f.UsedPct = &p
			}
			if st.files > 0 && st.files >= st.filesFree {
				f.Inodes, f.InodesUsed = st.files, st.files-st.filesFree
				p := float64(f.InodesUsed) / float64(st.files) * 100
				f.InodePct = &p
			}
		}
		r.Data = append(r.Data, f)
	}
	slices.SortFunc(r.Data, func(a, b model.Filesystem) int { return strings.Compare(a.Mount, b.Mount) })
	if hidden > 0 {
		r.Notes = append(r.Notes, "같은 장치의 중복 마운트와 컨테이너 overlay 마운트 "+strconv.Itoa(hidden)+"건은 표에서 제외했습니다.")
	}
	return nil
}

// statfsTimeout은 응답 없는 NFS 등에서 점검 전체가 멈추지 않게 한다.
func (c *Collector) statfsTimeout(point string) (fsStat, error) {
	type res struct {
		s   fsStat
		err error
	}
	ch := make(chan res, 1)
	go func() {
		s, err := c.statfs(c.path(point))
		ch <- res{s, err}
	}()
	select {
	case v := <-ch:
		return v.s, v.err
	case <-time.After(c.cfg.Timeout):
		return fsStat{}, model.Errf(model.ErrTimeout, "statfs "+point)
	}
}

func (c *Collector) blocks(r *model.Result[[]model.BlockDevice]) error {
	const base = "/sys/class/block"
	entries, err := os.ReadDir(c.path(base))
	if err != nil {
		return err
	}
	ms, err := c.mounts()
	if err != nil {
		r.Partial = append(r.Partial, model.Errf(model.ErrRead, "마운트 정보: "+err.Error()))
	}
	for _, e := range entries {
		name := e.Name()
		dir := base + "/" + name
		sectors, err := strconv.ParseUint(c.readTrim(dir+"/size"), 10, 64)
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") || strings.HasPrefix(name, "zram") || (err == nil && sectors == 0) {
			continue
		}
		if err != nil {
			r.Partial = append(r.Partial, model.Errf(model.ErrRead, name+" 크기"))
			continue
		}
		b := model.BlockDevice{Name: name, Kind: "disk", Size: sectors * 512}
		dev := c.readTrim(dir + "/dev")
		switch {
		case c.exists(dir + "/partition"):
			b.Kind = "partition"
			if real, err := filepath.EvalSymlinks(c.path(dir)); err == nil {
				b.Parent = filepath.Base(filepath.Dir(real))
			}
		case c.exists(dir + "/dm"):
			b.Kind = "device-mapper"
			b.Model = c.readTrim(dir + "/dm/name")
		case c.exists(dir + "/md"):
			b.Kind = "raid " + c.readTrim(dir+"/md/level")
		}
		if b.Parent == "" {
			b.Parent = strings.Join(c.names(dir+"/slaves"), ", ")
		}
		if b.Model == "" {
			b.Model = c.readTrim(dir + "/device/model")
		}
		for _, l := range lines(c.readTrim("/run/udev/data/b" + dev)) {
			if v, ok := strings.CutPrefix(l, "E:ID_FS_TYPE="); ok {
				b.FSType = v
			}
		}
		for _, m := range ms {
			// btrfs는 mountinfo의 장치 번호가 실제 장치와 다르므로 장치 경로로도 비교한다.
			if m.dev == dev || m.source == "/dev/"+name || (b.Kind == "device-mapper" && m.source == "/dev/mapper/"+b.Model) {
				if b.FSType == "" {
					b.FSType = m.fstype
				}
				if m.root == "/" || m.fstype == "btrfs" {
					b.Mounts = append(b.Mounts, m.point)
				}
			}
		}
		r.Data = append(r.Data, b)
	}
	return nil
}

// names는 디렉터리의 항목 이름을 반환한다. 없으면 빈 목록이다.
func (c *Collector) names(p string) []string {
	es, _ := os.ReadDir(c.path(p))
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}
