// Package model은 수집, 분석, 보고서 단계가 공유하는 데이터 구조를 정의한다.
package model

import (
	"errors"
	"io/fs"
	"net/netip"
	"time"
)

type Status string

const (
	Normal   Status = "NORMAL"
	Warning  Status = "WARNING"
	Critical Status = "CRITICAL"
	Failed   Status = "FAILED"
	Skipped  Status = "SKIPPED"
)

// ErrKind는 수집하지 못한 이유의 종류다.
type ErrKind string

const (
	ErrPermission  ErrKind = "권한 부족"
	ErrMissing     ErrKind = "명령어 없음"
	ErrTimeout     ErrKind = "시간 초과"
	ErrExit        ErrKind = "명령 실행 실패"
	ErrParse       ErrKind = "파싱 실패"
	ErrRead        ErrKind = "읽기 실패"
	ErrNoData      ErrKind = "정보 없음"
	ErrUnsupported ErrKind = "미지원" // 환경상 점검할 수 없음. FAILED가 아닌 SKIPPED로 판정한다
)

type CollectError struct {
	Kind ErrKind
	Msg  string
}

func (e *CollectError) Error() string { return string(e.Kind) + ": " + e.Msg }

func Errf(kind ErrKind, msg string) *CollectError { return &CollectError{kind, msg} }

// AsCollectError는 일반 오류를 종류가 있는 수집 오류로 바꾼다.
func AsCollectError(err error) *CollectError {
	var ce *CollectError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ce):
		return ce
	case errors.Is(err, fs.ErrPermission):
		return Errf(ErrPermission, err.Error())
	default:
		return Errf(ErrRead, err.Error())
	}
}

// Result는 수집 결과 하나다. Err이 있으면 Data를 쓰지 않는다.
// Partial은 Data는 유효하지만 일부를 얻지 못했을 때의 사유다.
type Result[T any] struct {
	Data    T
	Err     *CollectError
	Partial []*CollectError
	Notes   []string // 실패가 아닌 참고 사항
	At      time.Time
}

// 포인터 필드가 nil이면 확인하지 못한 값이다. 0으로 대체하지 않는다.

type OS struct {
	Name      string
	ID        string
	Version   string
	Family    string // "Ubuntu", "RHEL 계열", 빈 값은 미지원
	Supported bool
}

type Host struct {
	Hostname, Kernel, Arch string
	Uptime                 *time.Duration
}

type CPUInfo struct {
	Model    string
	Physical *int
	Logical  int
}

type BlockDevice struct {
	Name, Kind, Parent, Model string
	Size                      uint64
	FSType                    string
	Mounts                    []string
}

type Filesystem struct {
	Device, Mount, Type string
	ReadOnlyImage       bool // squashfs 등 항상 100%인 읽기 전용 이미지
	Err                 *CollectError
	Total, Used, Avail  uint64
	UsedPct             *float64
	Inodes, InodesUsed  uint64
	InodePct            *float64 // nil이면 inode 개념이 없는 파일시스템
}

type CPUUsage struct {
	Name string
	Pct  float64
}

type CPUUsages struct {
	Total    float64
	Cores    []CPUUsage
	Interval time.Duration
}

type LoadAvg struct{ L1, L5, L15 float64 }

type Memory struct {
	Total               uint64
	Available           *uint64
	SwapTotal, SwapFree uint64
}

type DiskIO struct {
	Name                string
	ReadBps, WriteBps   float64
	ReadIOPS, WriteIOPS float64
	BusyPct             float64
}

type DiskIOs struct {
	Disks    []DiskIO
	Interval time.Duration
}

type Interface struct {
	Name, Kind, MAC, Oper string
	Up                    bool
	MTU                   int
	Addrs                 []netip.Prefix
	Master                string   // 소속 브리지/본드
	Lower                 []string // VLAN 등의 하위 인터페이스
}

type NetCounters struct {
	RxBytes, RxPackets, RxErrors, RxDrops uint64
	TxBytes, TxPackets, TxErrors, TxDrops uint64
}

type NetStat struct {
	Name  string
	Total NetCounters
	Delta *NetCounters // nil이면 변화량을 계산할 수 없음
}

type NetStats struct {
	Items    []NetStat
	Interval time.Duration
}

type Route struct {
	Dest, Gateway, Dev, Metric, Type string
	V6                               bool
}

func (r Route) IsDefault() bool { return r.Dest == "default" }

type DNS struct {
	Servers, Upstream, Search []string
}

type Neighbor struct{ IP, Dev, MAC, State string }

type Peer struct {
	Addr  string
	Count int
}

type Connections struct {
	TCP                          map[string]int
	UDPConnected, UDPUnconnected int
	Peers                        []Peer // ESTABLISHED 원격 주소별 개수
}

type Reach struct {
	Target, Method string
	OK             bool
	Detail         string
	Err            *CollectError
}

type Process struct {
	PID       int
	User      string
	Name, Exe string
	CPUPct    *float64
	RSS, VSZ  uint64
	MemPct    *float64
}

type Processes struct {
	Items         []Process
	KernelThreads int
	Interval      time.Duration
}

type Service struct {
	Unit, Description, Load, Active, Sub, Enabled string
	MainPID                                       int
}

type Port struct {
	Proto, Addr string
	Port        uint16
	PIDs        []int
	Names       []string
	OwnerErr    *CollectError // 포트는 확인했으나 프로세스를 식별하지 못한 사유
}

// Snapshot은 한 번의 점검에서 수집한 모든 데이터다.
type Snapshot struct {
	Start, End time.Time
	Root       bool

	OS          Result[OS]
	Host        Result[Host]
	CPUInfo     Result[CPUInfo]
	Blocks      Result[[]BlockDevice]
	Filesystems Result[[]Filesystem]

	CPU    Result[CPUUsages]
	Load   Result[LoadAvg]
	Memory Result[Memory]
	DiskIO Result[DiskIOs]

	Interfaces  Result[[]Interface]
	NetStats    Result[NetStats]
	Routes      Result[[]Route]
	DNS         Result[DNS]
	Neighbors   Result[[]Neighbor]
	Connections Result[Connections]
	Reach       Result[[]Reach]

	Processes Result[Processes]
	Services  Result[[]Service]
	Ports     Result[[]Port]
}
