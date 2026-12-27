// Package collector는 Linux 서버의 상태를 읽기 전용으로 수집한다.
package collector

import (
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"linspect/internal/config"
	"linspect/internal/model"
	"linspect/internal/runner"
)

type commandRunner interface {
	Run(id runner.ID, extra ...string) (string, error)
}

// Collector의 필드는 테스트에서 가짜 /proc, /sys와 명령 결과를 쓰기 위해 분리했다.
type Collector struct {
	root   string
	run    commandRunner
	cfg    *config.Config
	statfs func(path string) (fsStat, error)
	addrs  func() (map[string][]netip.Prefix, error)
	arch   func() (string, error)
	log    io.Writer
}

func New(cfg *config.Config, log io.Writer) *Collector {
	return &Collector{
		root:   "/",
		run:    runner.New(cfg.Timeout),
		cfg:    cfg,
		statfs: statfs,
		addrs:  interfaceAddrs,
		arch:   machine,
		log:    log,
	}
}

// Collect는 모든 항목을 수집한다. 한 항목의 실패는 다른 항목에 영향을 주지 않는다.
func (c *Collector) Collect() *model.Snapshot {
	s := &model.Snapshot{Start: time.Now(), Root: os.Geteuid() == 0}

	// 점검 명령 자체의 부하가 섞이지 않도록 간격 측정을 가장 먼저 한다.
	c.step(fmt.Sprintf("자원 사용률 측정 (%s)", c.cfg.Interval))
	first := c.takeSample()
	time.Sleep(c.cfg.Interval)
	second := c.takeSample()
	collect(&s.CPU, func(r *model.Result[model.CPUUsages]) error { return cpuUsage(r, first, second) })
	collect(&s.DiskIO, func(r *model.Result[model.DiskIOs]) error { return c.diskIO(r, first, second) })
	collect(&s.NetStats, func(r *model.Result[model.NetStats]) error { return netStats(r, first, second) })
	collect(&s.Processes, func(r *model.Result[model.Processes]) error { return c.processes(r, first, second) })

	c.step("시스템 기본 정보")
	collect(&s.OS, c.osInfo)
	collect(&s.Host, c.host)
	collect(&s.CPUInfo, c.cpuInfo)
	collect(&s.Memory, c.memory)
	collect(&s.Load, c.load)
	collect(&s.Blocks, c.blocks)
	collect(&s.Filesystems, c.filesystems)

	c.step("네트워크")
	collect(&s.Interfaces, c.interfaces)
	collect(&s.Routes, c.routes)
	collect(&s.DNS, c.dns)
	collect(&s.Neighbors, c.neighbors)
	collect(&s.Connections, c.connections)
	collect(&s.Reach, c.reach)

	c.step("서비스")
	collect(&s.Services, c.services)

	c.step("리스닝 포트")
	collect(&s.Ports, c.ports)

	s.End = time.Now()
	return s
}

func (c *Collector) step(name string) { fmt.Fprintf(c.log, "- %s\n", name) }

// collect는 수집 함수의 오류와 panic을 해당 항목의 실패로만 기록한다.
func collect[T any](r *model.Result[T], fn func(*model.Result[T]) error) {
	defer func() {
		if p := recover(); p != nil {
			r.Err = model.Errf(model.ErrParse, fmt.Sprintf("예상하지 못한 데이터: %v", p))
		}
	}()
	r.At = time.Now()
	r.Err = model.AsCollectError(fn(r))
}

func (c *Collector) path(p string) string { return filepath.Join(c.root, p) }

func (c *Collector) read(p string) (string, error) {
	b, err := os.ReadFile(c.path(p))
	return string(b), err
}

// readTrim은 값 하나짜리 파일을 읽는다. 실패하면 빈 문자열이다.
func (c *Collector) readTrim(p string) string {
	s, err := c.read(p)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(s)
}

func (c *Collector) exists(p string) bool {
	_, err := os.Stat(c.path(p))
	return err == nil
}

func lines(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

func parseUints(f []string) ([]uint64, error) {
	out := make([]uint64, len(f))
	for i, s := range f {
		n, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			return nil, err
		}
		out[i] = n
	}
	return out, nil
}

func parseErr(format string, a ...any) error {
	return model.Errf(model.ErrParse, fmt.Sprintf(format, a...))
}
