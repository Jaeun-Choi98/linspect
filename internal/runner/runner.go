// Package runner는 허용 목록에 있는 읽기 전용 명령만 실행한다.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"linspect/internal/model"
)

// ID는 허용된 명령의 식별자다. 호출자는 명령 문자열을 직접 넘길 수 없다.
type ID int

const (
	UnitFiles ID = iota
	Units
	ShowUnits // 인자: 서비스 유닛명
	RouteV4
	RouteV6
	Neigh
	LsCPU
	Ping // 인자: IP 하나
)

type spec struct {
	bin   string
	args  []string
	valid func(string) bool // 추가 인자 검증. nil이면 추가 인자를 받지 않는다
}

var unitName = regexp.MustCompile(`^[A-Za-z0-9:_.\\@-]+\.service$`)

func validIP(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

var allowed = map[ID]spec{
	UnitFiles: {"systemctl", []string{"list-unit-files", "--type=service", "--full", "--no-legend", "--no-pager"}, nil},
	Units:     {"systemctl", []string{"list-units", "--type=service", "--all", "--full", "--plain", "--no-legend", "--no-pager"}, nil},
	ShowUnits: {"systemctl", []string{"show", "--no-pager", "--property=Id,Description,LoadState,ActiveState,SubState,UnitFileState,MainPID", "--"}, unitName.MatchString},
	RouteV4:   {"ip", []string{"-o", "-4", "route", "show"}, nil},
	RouteV6:   {"ip", []string{"-o", "-6", "route", "show"}, nil},
	Neigh:     {"ip", []string{"neigh", "show"}, nil},
	LsCPU:     {"lscpu", nil, nil},
	Ping:      {"ping", []string{"-n", "-c", "1", "-W", "2"}, validIP},
}

// 일반 사용자의 PATH에 sbin이 없는 경우가 있고, root로 실행할 때 PATH를 신뢰하지 않기 위해 고정한다.
var searchDirs = []string{"/usr/bin", "/usr/sbin", "/bin", "/sbin"}

// ExitError는 0이 아닌 종료 코드다.
type ExitError struct {
	Code   int
	Stderr string
}

func (e *ExitError) Error() string { return fmt.Sprintf("종료 코드 %d: %s", e.Code, e.Stderr) }

type Runner struct {
	Timeout time.Duration
	Dirs    []string // 테스트에서만 바꾼다
}

func New(timeout time.Duration) *Runner { return &Runner{Timeout: timeout, Dirs: searchDirs} }

// Run은 명령을 실행하고 표준 출력을 반환한다. 오류는 항상 *model.CollectError를 감싼다.
func (r *Runner) Run(id ID, extra ...string) (string, error) {
	s, ok := allowed[id]
	if !ok {
		return "", model.Errf(model.ErrExit, "허용되지 않은 명령입니다")
	}
	for _, a := range extra {
		if s.valid == nil || !s.valid(a) {
			return "", model.Errf(model.ErrExit, fmt.Sprintf("%s: 허용되지 않은 인자 %q", s.bin, a))
		}
	}
	bin := r.lookup(s.bin)
	if bin == "" {
		return "", model.Errf(model.ErrMissing, s.bin)
	}

	ctx, cancel := context.WithTimeout(context.Background(), r.Timeout)
	defer cancel()
	args := append(append([]string{}, s.args...), extra...)
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = []string{"PATH=" + strings.Join(searchDirs, ":"), "LC_ALL=C", "SYSTEMD_COLORS=0"}
	cmd.WaitDelay = time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	err := cmd.Run()
	label := s.bin
	if len(s.args) > 0 {
		label += " " + s.args[0]
	}
	if ctx.Err() != nil {
		return "", model.Errf(model.ErrTimeout, fmt.Sprintf("%s (%s)", label, r.Timeout))
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		msg := firstLine(stderr.String())
		kind := model.ErrExit
		low := strings.ToLower(msg)
		if strings.Contains(low, "permission denied") || strings.Contains(low, "not permitted") || strings.Contains(low, "access denied") {
			kind = model.ErrPermission
		}
		x := &ExitError{ee.ExitCode(), msg}
		return "", errors.Join(model.Errf(kind, label+": "+x.Error()), x)
	}
	if err != nil {
		return "", model.Errf(model.ErrExit, label+": "+err.Error())
	}
	return stdout.String(), nil
}

func (r *Runner) lookup(name string) string {
	for _, d := range r.Dirs {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

func firstLine(s string) string {
	s, _, _ = strings.Cut(strings.TrimSpace(s), "\n")
	return s
}
