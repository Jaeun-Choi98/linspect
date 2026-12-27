// Package analyzer는 수집 데이터를 임계값과 비교해 상태를 판정한다.
package analyzer

import (
	"fmt"
	"strings"

	"linspect/internal/config"
	"linspect/internal/model"
)

type Category string

const (
	System   Category = "System"
	Resource Category = "Resource"
	Network  Category = "Network"
	Process  Category = "Process & Service"
	Ports    Category = "Listening Ports"
)

var Categories = []Category{System, Resource, Network, Process, Ports}

// Finding은 판정 하나다. Basis는 판정의 근거가 된 수집값 또는 실패 사유다.
type Finding struct {
	Category Category
	Item     string
	Status   model.Status
	Basis    string
}

type Analysis struct{ Findings []Finding }

func (a *Analysis) add(c Category, item string, s model.Status, basis string) {
	a.Findings = append(a.Findings, Finding{c, item, s, basis})
}

// Of는 항목의 상태를 찾는다. 판정이 없으면 빈 값이다.
func (a *Analysis) Of(item string) model.Status {
	for _, f := range a.Findings {
		if f.Item == item {
			return f.Status
		}
	}
	return ""
}

var rank = map[model.Status]int{model.Skipped: 0, model.Normal: 1, model.Warning: 2, model.Failed: 3, model.Critical: 4}

func worst(fs []Finding) model.Status {
	s := model.Skipped
	for _, f := range fs {
		if rank[f.Status] > rank[s] {
			s = f.Status
		}
	}
	return s
}

func (a *Analysis) Overall() model.Status { return worst(a.Findings) }

// Category는 영역의 상태를 CRITICAL > FAILED > WARNING > NORMAL 순으로 정한다.
func (a *Analysis) Category(c Category) (model.Status, string) {
	var fs []Finding
	for _, f := range a.Findings {
		if f.Category == c {
			fs = append(fs, f)
		}
	}
	return worst(fs), Counts(fs)
}

func Counts(fs []Finding) string {
	n := map[model.Status]int{}
	for _, f := range fs {
		n[f.Status]++
	}
	var parts []string
	for _, x := range []struct {
		s model.Status
		l string
	}{{model.Normal, "정상"}, {model.Warning, "주의"}, {model.Critical, "위험"}, {model.Failed, "수집 실패"}, {model.Skipped, "미점검"}} {
		if n[x.s] > 0 {
			parts = append(parts, fmt.Sprintf("%s %d건", x.l, n[x.s]))
		}
	}
	out := strings.Join(parts, ", ")
	if n[model.Failed] > 0 && n[model.Failed] < len(fs)-n[model.Skipped] {
		out += " (부분 수집)"
	}
	return out
}

// collected는 수집 실패와 부분 실패를 기록하고, 데이터를 판정할 수 있으면 true를 반환한다.
func collected[T any](a *Analysis, c Category, item string, r model.Result[T]) bool {
	if r.Err != nil {
		a.add(c, item, failure(r.Err), r.Err.Error())
		return false
	}
	for _, p := range r.Partial {
		a.add(c, item+"(일부)", failure(p), p.Error())
	}
	return true
}

// failure는 수집 실패와 환경상 제공되지 않는 정보를 구분한다.
func failure(e *model.CollectError) model.Status {
	if e.Kind == model.ErrUnsupported {
		return model.Skipped
	}
	return model.Failed
}

func judge(v float64, t config.Threshold) model.Status {
	switch {
	case v >= t.Crit:
		return model.Critical
	case v >= t.Warn:
		return model.Warning
	}
	return model.Normal
}

func basis(value string, t config.Threshold) string {
	return fmt.Sprintf("%s (기준: 주의 %g, 위험 %g)", value, t.Warn, t.Crit)
}

func Analyze(s *model.Snapshot, cfg *config.Config) *Analysis {
	a := &Analysis{}

	if collected(a, System, "운영체제", s.OS) {
		if s.OS.Data.Supported {
			a.add(System, "운영체제", model.Normal, s.OS.Data.Name)
		} else {
			a.add(System, "운영체제", model.Warning, s.OS.Data.Name+": 지원 대상(Ubuntu, RHEL 계열)이 아니므로 결과가 정확하지 않을 수 있습니다")
		}
	}
	if collected(a, System, "호스트 정보", s.Host) {
		a.add(System, "호스트 정보", model.Normal, "수집 완료")
	}
	if collected(a, System, "CPU 정보", s.CPUInfo) {
		a.add(System, "CPU 정보", model.Normal, "수집 완료")
	}
	if collected(a, System, "디스크·파티션", s.Blocks) {
		a.add(System, "디스크·파티션", model.Normal, fmt.Sprintf("%d개 확인", len(s.Blocks.Data)))
	}

	if collected(a, Resource, "CPU 사용률", s.CPU) {
		v := s.CPU.Data.Total
		a.add(Resource, "CPU 사용률", judge(v, cfg.CPU), basis(fmt.Sprintf("%.1f%%", v), cfg.CPU))
	}
	if collected(a, Resource, "Load Average", s.Load) {
		if s.CPUInfo.Err != nil {
			a.add(Resource, "Load Average", model.Failed, "논리 코어 수를 알 수 없어 판정할 수 없습니다")
		} else {
			v := s.Load.Data.L5 / float64(s.CPUInfo.Data.Logical)
			a.add(Resource, "Load Average", judge(v, cfg.Load),
				basis(fmt.Sprintf("5분 평균 %.2f / 논리 코어 %d = %.2f", s.Load.Data.L5, s.CPUInfo.Data.Logical, v), cfg.Load))
		}
	}
	if collected(a, Resource, "메모리·Swap", s.Memory) {
		m := s.Memory.Data
		if m.Available != nil {
			v := (1 - float64(min(*m.Available, m.Total))/float64(m.Total)) * 100
			a.add(Resource, "메모리", judge(v, cfg.Memory), basis(fmt.Sprintf("%.1f%%", v), cfg.Memory))
		}
		if m.SwapTotal == 0 {
			a.add(Resource, "Swap", model.Skipped, "Swap이 설정되어 있지 않습니다")
		} else {
			v := (1 - float64(min(m.SwapFree, m.SwapTotal))/float64(m.SwapTotal)) * 100
			a.add(Resource, "Swap", judge(v, cfg.Swap), basis(fmt.Sprintf("%.1f%%", v), cfg.Swap))
		}
	}
	if collected(a, Resource, "파일시스템", s.Filesystems) {
		for _, f := range s.Filesystems.Data {
			disk, inode := "디스크 "+f.Mount, "Inode "+f.Mount
			switch {
			case f.Err != nil:
				a.add(Resource, disk, model.Failed, f.Err.Error())
			case f.ReadOnlyImage:
				a.add(Resource, disk, model.Skipped, f.Type+" 읽기 전용 이미지는 항상 가득 차 있으므로 판정하지 않습니다")
			default:
				if f.UsedPct != nil {
					a.add(Resource, disk, judge(*f.UsedPct, cfg.Disk), basis(fmt.Sprintf("%.1f%%", *f.UsedPct), cfg.Disk))
				}
				if f.InodePct != nil {
					a.add(Resource, inode, judge(*f.InodePct, cfg.Inode), basis(fmt.Sprintf("%.1f%%", *f.InodePct), cfg.Inode))
				}
			}
		}
	}
	if collected(a, Resource, "디스크 I/O", s.DiskIO) {
		a.add(Resource, "디스크 I/O", model.Normal, "수집 완료(임계값 판정 없음)")
	}

	if collected(a, Network, "인터페이스", s.Interfaces) {
		a.add(Network, "인터페이스", model.Normal, fmt.Sprintf("%d개 확인", len(s.Interfaces.Data)))
	}
	if collected(a, Network, "RX/TX 카운터", s.NetStats) {
		for _, n := range s.NetStats.Data.Items {
			if n.Delta == nil {
				continue
			}
			v := float64(n.Delta.RxErrors + n.Delta.RxDrops + n.Delta.TxErrors + n.Delta.TxDrops)
			a.add(Network, "오류·드롭 "+n.Name, judge(v, cfg.NetErr),
				basis(fmt.Sprintf("측정 간격 %.1f초 동안 %.0f개 증가", s.NetStats.Data.Interval.Seconds(), v), cfg.NetErr))
		}
	}
	if collected(a, Network, "라우팅", s.Routes) {
		a.add(Network, "라우팅", model.Normal, fmt.Sprintf("%d개 경로 확인", len(s.Routes.Data)))
	}
	if collected(a, Network, "DNS", s.DNS) {
		a.add(Network, "DNS", model.Normal, fmt.Sprintf("네임서버 %d개 확인", len(s.DNS.Data.Servers)))
	}
	if collected(a, Network, "Neighbor/ARP", s.Neighbors) {
		a.add(Network, "Neighbor/ARP", model.Normal, fmt.Sprintf("%d개 확인", len(s.Neighbors.Data)))
	}
	if collected(a, Network, "TCP/UDP 연결", s.Connections) {
		a.add(Network, "TCP/UDP 연결", model.Normal, "수집 완료")
	}
	if collected(a, Network, "통신 확인", s.Reach) {
		for _, t := range s.Reach.Data {
			st, b := model.Normal, t.Method+": "+t.Detail
			if t.Err != nil {
				st, b = model.Failed, t.Method+": "+t.Err.Error()
			} else if !t.OK {
				st = model.Warning
			}
			a.add(Network, "통신 확인 "+t.Target, st, b)
		}
	}

	if collected(a, Process, "프로세스", s.Processes) {
		a.add(Process, "프로세스", model.Normal, fmt.Sprintf("%d개 확인", len(s.Processes.Data.Items)))
	}
	if collected(a, Process, "systemd 서비스", s.Services) {
		var failed []string
		for _, v := range s.Services.Data {
			if v.Active == "failed" {
				failed = append(failed, v.Unit)
			}
		}
		if len(failed) > 0 {
			a.add(Process, "systemd 서비스", model.Warning, fmt.Sprintf("failed 상태 %d개: %s", len(failed), strings.Join(failed, ", ")))
		} else {
			a.add(Process, "systemd 서비스", model.Normal, fmt.Sprintf("%d개 확인, failed 상태 없음", len(s.Services.Data)))
		}
	}

	if collected(a, Ports, "리스닝 포트", s.Ports) {
		a.add(Ports, "리스닝 포트", model.Normal, fmt.Sprintf("%d개 확인", len(s.Ports.Data)))
	}
	return a
}
