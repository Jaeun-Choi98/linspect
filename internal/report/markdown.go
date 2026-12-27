// Package report는 정규화된 데이터로 Markdown 보고서를 만들고 저장한다.
package report

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"linspect/internal/analyzer"
	"linspect/internal/config"
	"linspect/internal/model"
)

const maxPeers = 20

type builder struct {
	strings.Builder
	s *model.Snapshot
	a *analyzer.Analysis
}

func (b *builder) p(format string, a ...any) { fmt.Fprintf(&b.Builder, format+"\n\n", a...) }

func (b *builder) table(header []string, rows [][]string) {
	if len(rows) == 0 {
		b.p("데이터가 없습니다.")
		return
	}
	b.WriteString("| " + strings.Join(header, " | ") + " |\n|" + strings.Repeat("---|", len(header)) + "\n")
	for _, r := range rows {
		b.WriteString("|")
		for _, c := range r {
			b.WriteString(" " + cell(c) + " |")
		}
		b.WriteString("\n")
	}
	b.WriteString("\n")
}

// section은 제목, 수집 시각, 실패 사유를 쓰고 표를 출력할 수 있으면 true를 반환한다.
func section[T any](b *builder, title string, r model.Result[T]) bool {
	b.p("### %s", title)
	if r.Err != nil {
		if r.Err.Kind == model.ErrUnsupported {
			b.p("점검하지 않음(SKIPPED): %s", cell(r.Err.Msg))
		} else {
			b.p("**수집 불가(FAILED)** - %s", cell(r.Err.Error()))
		}
		return false
	}
	b.p("수집 시각: %s", r.At.Format(timeLayout))
	for _, p := range r.Partial {
		if p.Kind == model.ErrUnsupported {
			b.p("일부 미지원(SKIPPED): %s", cell(p.Msg))
		} else {
			b.p("**일부 수집 불가(FAILED)** - %s", cell(p.Error()))
		}
	}
	for _, n := range r.Notes {
		b.p("참고: %s", cell(n))
	}
	return true
}

func Render(s *model.Snapshot, a *analyzer.Analysis, cfg *config.Config) string {
	b := &builder{s: s, a: a}
	b.p("# Linux 서버 점검 보고서")
	b.overview()
	b.system()
	b.resource(cfg)
	b.network()
	b.process()
	b.ports()
	b.summary()
	return strings.TrimRight(b.String(), "\n") + "\n"
}

func (b *builder) overview() {
	s := b.s
	b.p("## 1. Inspection Overview")
	osName, host := unknown, unknown
	if s.OS.Err == nil {
		osName = s.OS.Data.Name
		if s.OS.Data.Supported {
			osName += " (" + s.OS.Data.Family + ")"
		} else {
			osName += " (지원 대상 아님)"
		}
	}
	if s.Host.Err == nil {
		host = orUnknown(s.Host.Data.Hostname)
	}
	priv := "일반 사용자(일부 항목은 권한 부족으로 수집되지 않을 수 있음)"
	if s.Root {
		priv = "root"
	}
	b.table([]string{"항목", "값"}, [][]string{
		{"점검 일시", s.Start.Format("2006-01-02 15:04:05 MST (-07:00)")},
		{"호스트명", host},
		{"운영체제", osName},
		{"점검 시작", s.Start.Format(timeLayout)},
		{"점검 종료", s.End.Format(timeLayout)},
		{"실행 권한", priv},
		{"전체 결과", string(b.a.Overall())},
		{"결과 요약", analyzer.Counts(b.a.Findings)},
	})
	b.p("영역별 결과와 판정 근거는 [7. Inspection Summary](#7-inspection-summary)에 있습니다.")
}

func (b *builder) system() {
	s := b.s
	b.p("## 2. System Information")
	if section(b, "운영체제", s.OS) {
		o := s.OS.Data
		b.table([]string{"배포판", "ID", "버전", "계열"}, [][]string{{orUnknown(o.Name), o.ID, orUnknown(o.Version), orDash(o.Family)}})
	}
	if section(b, "호스트", s.Host) {
		h := s.Host.Data
		up := unknown
		if h.Uptime != nil {
			up = uptime(*h.Uptime)
		}
		b.table([]string{"호스트명", "커널", "아키텍처", "가동 시간"}, [][]string{{orUnknown(h.Hostname), orUnknown(h.Kernel), orUnknown(h.Arch), up}})
	}
	if section(b, "CPU", s.CPUInfo) {
		c := s.CPUInfo.Data
		phys := unknown
		if c.Physical != nil {
			phys = comma(*c.Physical)
		}
		b.table([]string{"모델", "물리 코어", "논리 코어"}, [][]string{{orUnknown(c.Model), phys, comma(c.Logical)}})
	}
	b.p("### 메모리 총량")
	if s.Memory.Err != nil {
		b.p("**수집 불가(FAILED)** - %s", cell(s.Memory.Err.Error()))
	} else {
		b.table([]string{"전체 메모리", "전체 Swap"}, [][]string{{size(s.Memory.Data.Total), size(s.Memory.Data.SwapTotal)}})
	}
	if section(b, "디스크 및 파티션", s.Blocks) {
		var rows [][]string
		for _, d := range s.Blocks.Data {
			rows = append(rows, []string{d.Name, d.Kind, orDash(d.Parent), size(d.Size), orDash(d.FSType), orDash(strings.Join(d.Mounts, ", ")), orDash(d.Model)})
		}
		b.table([]string{"장치", "종류", "상위 장치", "크기", "파일시스템", "마운트", "모델/이름"}, rows)
	}
	b.p("### 파일시스템")
	if s.Filesystems.Err != nil {
		b.p("**수집 불가(FAILED)** - %s", cell(s.Filesystems.Err.Error()))
	} else {
		var rows [][]string
		for _, f := range s.Filesystems.Data {
			total := unknown
			if f.Err == nil {
				total = size(f.Total)
			}
			rows = append(rows, []string{f.Device, f.Mount, f.Type, total})
		}
		b.table([]string{"장치", "마운트", "종류", "크기"}, rows)
	}
}

func (b *builder) status(item string) string { return orDash(string(b.a.Of(item))) }

func (b *builder) resource(cfg *config.Config) {
	s := b.s
	b.p("## 3. Resource Information")
	var rows [][]string
	for _, t := range []struct {
		n string
		t config.Threshold
	}{{"CPU 사용률(%)", cfg.CPU}, {"Load(5분 평균 / 논리 코어)", cfg.Load}, {"메모리 사용률(%)", cfg.Memory}, {"Swap 사용률(%)", cfg.Swap},
		{"디스크 사용률(%)", cfg.Disk}, {"Inode 사용률(%)", cfg.Inode}, {"인터페이스 오류+드롭 증가(개)", cfg.NetErr}} {
		rows = append(rows, []string{t.n, fmt.Sprintf("%g 이상", t.t.Warn), fmt.Sprintf("%g 이상", t.t.Crit)})
	}
	b.p("### 판정 기준")
	b.p("이번 점검에 적용한 임계값입니다. 기본값은 예시값이므로 운영 환경에 맞게 `env.ini`에서 조정하십시오.")
	b.table([]string{"항목", "주의", "위험"}, rows)

	if section(b, "CPU 사용률", s.CPU) {
		c := s.CPU.Data
		b.p("%.1f초 간격으로 두 번 측정한 구간 평균입니다.", c.Interval.Seconds())
		rows := [][]string{{"전체", fmt.Sprintf("%.1f%%", c.Total), b.status("CPU 사용률")}}
		for _, x := range c.Cores {
			rows = append(rows, []string{x.Name, fmt.Sprintf("%.1f%%", x.Pct), "-"})
		}
		b.table([]string{"CPU", "사용률", "상태"}, rows)
	}
	if section(b, "Load Average", s.Load) {
		l := s.Load.Data
		b.table([]string{"1분", "5분", "15분", "상태"}, [][]string{{fmt.Sprintf("%.2f", l.L1), fmt.Sprintf("%.2f", l.L5), fmt.Sprintf("%.2f", l.L15), b.status("Load Average")}})
	}
	if section(b, "메모리 및 Swap", s.Memory) {
		m := s.Memory.Data
		used, avail, p := unknown, unknown, unknown
		if m.Available != nil {
			u := m.Total - min(*m.Available, m.Total)
			used, avail = size(u), size(*m.Available)
			p = fmt.Sprintf("%.1f%%", float64(u)/float64(m.Total)*100)
		}
		rows := [][]string{{"메모리", size(m.Total), used, avail, p, b.status("메모리")}}
		if m.SwapTotal == 0 {
			rows = append(rows, []string{"Swap", "설정 없음", "-", "-", "-", b.status("Swap")})
		} else {
			u := m.SwapTotal - min(m.SwapFree, m.SwapTotal)
			rows = append(rows, []string{"Swap", size(m.SwapTotal), size(u), size(m.SwapFree), fmt.Sprintf("%.1f%%", float64(u)/float64(m.SwapTotal)*100), b.status("Swap")})
		}
		b.table([]string{"구분", "전체", "사용", "가용/여유", "사용률", "상태"}, rows)
		b.p("메모리 사용량은 전체에서 가용(MemAvailable)을 뺀 값으로, 회수 가능한 캐시는 제외됩니다.")
	}
	if section(b, "디스크 사용량", s.Filesystems) {
		var disk, inode [][]string
		for _, f := range s.Filesystems.Data {
			st := b.status("디스크 " + f.Mount)
			if f.Err != nil {
				disk = append(disk, []string{f.Mount, f.Device, "수집 불가", "-", "-", "-", st})
				continue
			}
			disk = append(disk, []string{f.Mount, f.Device, size(f.Total), size(f.Used), size(f.Avail), pct(f.UsedPct), st})
			if f.InodePct == nil {
				inode = append(inode, []string{f.Mount, "미지원", "-", "-", "-"})
			} else {
				inode = append(inode, []string{f.Mount, comma(f.Inodes), comma(f.InodesUsed), pct(f.InodePct), b.status("Inode " + f.Mount)})
			}
		}
		b.table([]string{"마운트", "장치", "전체", "사용", "사용 가능", "사용률", "상태"}, disk)
		b.p("### Inode 사용량")
		b.p("수집 시각: %s", s.Filesystems.At.Format(timeLayout))
		b.table([]string{"마운트", "전체", "사용", "사용률", "상태"}, inode)
	}
	if section(b, "디스크 I/O", s.DiskIO) {
		b.p("%.1f초 동안의 평균입니다.", s.DiskIO.Data.Interval.Seconds())
		var rows [][]string
		for _, d := range s.DiskIO.Data.Disks {
			rows = append(rows, []string{d.Name, bytesIEC(d.ReadBps) + "/s", bytesIEC(d.WriteBps) + "/s", fmt.Sprintf("%.1f", d.ReadIOPS), fmt.Sprintf("%.1f", d.WriteIOPS), fmt.Sprintf("%.1f%%", d.BusyPct)})
		}
		b.table([]string{"장치", "읽기", "쓰기", "읽기 IOPS", "쓰기 IOPS", "사용 시간 비율"}, rows)
	}
}

func (b *builder) network() {
	s := b.s
	b.p("## 4. Network Information")
	if section(b, "인터페이스", s.Interfaces) {
		var rows [][]string
		for _, i := range s.Interfaces.Data {
			var v4, v6 []string
			for _, a := range i.Addrs {
				if a.Addr().Is4() {
					v4 = append(v4, a.String())
				} else {
					v6 = append(v6, a.String())
				}
			}
			up := "비활성"
			if i.Up {
				up = "활성"
			}
			rel := i.Master
			if rel == "" {
				rel = strings.Join(i.Lower, ", ")
			}
			rows = append(rows, []string{i.Name, i.Kind, up, orUnknown(i.Oper), orDash(strings.Join(v4, ", ")), orDash(strings.Join(v6, ", ")), orDash(i.MAC), strconv.Itoa(i.MTU), orDash(rel)})
		}
		b.table([]string{"이름", "종류", "관리 상태", "링크 상태", "IPv4", "IPv6", "MAC", "MTU", "소속/하위"}, rows)
	}
	if section(b, "라우팅 테이블", s.Routes) {
		var gw, rows [][]string
		for _, r := range s.Routes.Data {
			v := "IPv4"
			if r.V6 {
				v = "IPv6"
			}
			rows = append(rows, []string{v, r.Dest, orDash(r.Gateway), orDash(r.Dev), orDash(r.Metric), r.Type})
			if r.IsDefault() && r.Type == "unicast" {
				gw = append(gw, []string{v, orDash(r.Gateway), orDash(r.Dev), orDash(r.Metric)})
			}
		}
		b.table([]string{"구분", "목적지", "게이트웨이", "인터페이스", "메트릭", "종류"}, rows)
		b.p("### 기본 게이트웨이")
		b.table([]string{"구분", "게이트웨이", "인터페이스", "메트릭"}, gw)
	}
	if section(b, "DNS", s.DNS) {
		var rows [][]string
		for _, n := range s.DNS.Data.Servers {
			rows = append(rows, []string{"네임서버", n, "/etc/resolv.conf"})
		}
		for _, n := range s.DNS.Data.Upstream {
			rows = append(rows, []string{"상위 네임서버", n, "systemd-resolved"})
		}
		if len(s.DNS.Data.Search) > 0 {
			rows = append(rows, []string{"검색 도메인", strings.Join(s.DNS.Data.Search, ", "), "/etc/resolv.conf"})
		}
		b.table([]string{"구분", "값", "출처"}, rows)
	}
	if section(b, "Neighbor/ARP", s.Neighbors) {
		var rows [][]string
		for _, n := range s.Neighbors.Data {
			rows = append(rows, []string{n.IP, orUnknown(n.MAC), n.Dev, n.State})
		}
		b.table([]string{"IP", "MAC", "인터페이스", "상태"}, rows)
	}
	if section(b, "RX/TX 누적 카운터", s.NetStats) {
		b.p("부팅 또는 인터페이스 생성 이후의 누적값이며 순간 트래픽이 아닙니다.")
		var total, delta [][]string
		for _, n := range s.NetStats.Data.Items {
			t := n.Total
			total = append(total, []string{n.Name, comma(t.RxBytes), comma(t.RxPackets), comma(t.RxErrors), comma(t.RxDrops), comma(t.TxBytes), comma(t.TxPackets), comma(t.TxErrors), comma(t.TxDrops)})
			if d := n.Delta; d != nil {
				sec := s.NetStats.Data.Interval.Seconds()
				delta = append(delta, []string{n.Name, bytesIEC(float64(d.RxBytes)/sec) + "/s", bytesIEC(float64(d.TxBytes)/sec) + "/s",
					comma(d.RxPackets), comma(d.TxPackets), comma(d.RxErrors + d.TxErrors), comma(d.RxDrops + d.TxDrops), b.status("오류·드롭 " + n.Name)})
			} else {
				delta = append(delta, []string{n.Name, unknown, unknown, unknown, unknown, unknown, unknown, string(model.Failed)})
			}
		}
		b.table([]string{"이름", "RX 바이트", "RX 패킷", "RX 오류", "RX 드롭", "TX 바이트", "TX 패킷", "TX 오류", "TX 드롭"}, total)
		b.p("### RX/TX 변화량")
		b.p("%.1f초 간격으로 두 번 측정한 차이입니다.", s.NetStats.Data.Interval.Seconds())
		b.table([]string{"이름", "RX 평균", "TX 평균", "RX 패킷 증가", "TX 패킷 증가", "오류 증가", "드롭 증가", "상태"}, delta)
	}
	if section(b, "TCP/UDP 연결 현황", s.Connections) {
		c := s.Connections.Data
		var rows [][]string
		var states []string
		for k := range c.TCP {
			states = append(states, k)
		}
		slices.Sort(states)
		for _, k := range states {
			rows = append(rows, []string{"TCP", k, comma(c.TCP[k])})
		}
		rows = append(rows, []string{"UDP", "원격 주소 지정", comma(c.UDPConnected)}, []string{"UDP", "원격 주소 없음", comma(c.UDPUnconnected)})
		b.table([]string{"프로토콜", "상태", "소켓 수"}, rows)
		if len(c.Peers) > 0 {
			b.p("원격 주소별 ESTABLISHED 연결 수(전체 %s개 주소 중 상위 %d개까지)", comma(len(c.Peers)), maxPeers)
			rows = nil
			for _, p := range c.Peers[:min(len(c.Peers), maxPeers)] {
				rows = append(rows, []string{p.Addr, comma(p.Count)})
			}
			b.table([]string{"원격 주소", "연결 수"}, rows)
		}
	}
	if section(b, "내부 대상 통신 확인", s.Reach) {
		var rows [][]string
		for _, r := range s.Reach.Data {
			d := r.Detail
			if r.Err != nil {
				d = r.Err.Error()
			}
			rows = append(rows, []string{r.Target, r.Method, d, b.status("통신 확인 " + r.Target)})
		}
		b.table([]string{"대상", "방법", "결과", "상태"}, rows)
	}
	b.p("### 네트워크 구성도")
	if code, err := mermaid(s); err != nil {
		b.p("다이어그램을 생성하지 못했습니다: %s", cell(err.Error()))
	} else {
		b.p("수집된 정보로 확인된 관계만 표시합니다. 루프백과 링크 로컬 주소, IP 없이 꺼져 있는 가상 인터페이스, IP와 기본 경로가 없는 veth는 제외했습니다.")
		b.p("```mermaid\n%s```", code)
	}
}

func (b *builder) process() {
	s := b.s
	b.p("## 5. Process & Service")
	if section(b, "프로세스", s.Processes) {
		d := s.Processes.Data
		b.p("CPU 사용률은 %.1f초 구간 평균이며 코어 1개를 100%%로 봅니다. 측정 중 시작된 프로세스는 `확인 불가`로 표시합니다.", d.Interval.Seconds())
		b.p("RSS는 실제 물리 메모리 사용량(공유 메모리 포함), VSZ는 할당된 가상 주소 공간 크기입니다. 메모리 사용률은 RSS / 전체 메모리입니다.")
		b.p("커널 스레드 %s개는 표에서 제외했습니다. 실행 인자에는 비밀번호가 포함될 수 있어 실행 파일만 표시합니다.", comma(d.KernelThreads))
		var rows [][]string
		for _, p := range d.Items {
			rows = append(rows, []string{strconv.Itoa(p.PID), orUnknown(p.User), p.Name, orDash(p.Exe), pct(p.CPUPct), size(p.RSS), size(p.VSZ), pct(p.MemPct)})
		}
		b.table([]string{"PID", "사용자", "프로세스명", "실행 파일", "CPU", "RSS", "VSZ", "메모리"}, rows)
	}
	if section(b, "systemd 서비스", s.Services) {
		b.p("등록된 서비스 유닛 전체입니다. Enabled는 부팅 시 자동 시작 설정이며 현재 실행 상태(Active State)와는 별개입니다.")
		var rows [][]string
		for _, v := range s.Services.Data {
			pid := "-"
			if v.MainPID > 0 {
				pid = strconv.Itoa(v.MainPID)
			}
			if strings.HasSuffix(v.Unit, "@.service") {
				rows = append(rows, []string{v.Unit, "템플릿 유닛", "-", "-", "-", orUnknown(v.Enabled), pid})
				continue
			}
			rows = append(rows, []string{v.Unit, orDash(v.Description), orUnknown(v.Load), orUnknown(v.Active), orUnknown(v.Sub), orDash(v.Enabled), pid})
		}
		b.table([]string{"Unit", "Description", "Load State", "Active State", "Sub State", "Enabled", "Main PID"}, rows)
	}
}

func (b *builder) ports() {
	b.p("## 6. Listening Ports")
	if !section(b, "리스닝 포트", b.s.Ports) {
		return
	}
	for _, proto := range []string{"tcp", "udp"} {
		b.p("#### %s", strings.ToUpper(proto))
		var rows [][]string
		for _, p := range b.s.Ports.Data {
			if !strings.HasPrefix(p.Proto, proto) {
				continue
			}
			pid, name := "", strings.Join(p.Names, ", ")
			for i, n := range p.PIDs {
				if i > 0 {
					pid += ", "
				}
				pid += strconv.Itoa(n)
			}
			if p.OwnerErr != nil {
				pid, name = unknown, "식별 실패 - "+p.OwnerErr.Error()
			}
			rows = append(rows, []string{strings.ToUpper(p.Proto), strconv.Itoa(int(p.Port)), p.Addr, pid, orUnknown(name)})
		}
		b.table([]string{"프로토콜", "포트", "바인딩 주소", "PID", "프로세스명"}, rows)
	}
}

func (b *builder) summary() {
	b.p("## 7. Inspection Summary")
	var rows [][]string
	for _, c := range analyzer.Categories {
		st, desc := b.a.Category(c)
		rows = append(rows, []string{string(c), string(st), desc})
	}
	b.table([]string{"Category", "Status", "Description"}, rows)
	b.p("영역의 상태는 포함된 항목 중 CRITICAL, FAILED, WARNING, NORMAL 순으로 가장 우선하는 상태입니다. FAILED는 자원 위험이 아니라 일부 또는 전체 정보를 수집하지 못했다는 뜻입니다.")
	b.p("### 판정 근거")
	rows = nil
	for _, f := range b.a.Findings {
		rows = append(rows, []string{string(f.Category), f.Item, string(f.Status), f.Basis})
	}
	b.table([]string{"영역", "항목", "상태", "근거"}, rows)
	b.p("보고서 생성 시각: %s", time.Now().Format(timeLayout))
}
