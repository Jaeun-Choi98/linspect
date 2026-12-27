package runner

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"linspect/internal/model"
)

func fake(t *testing.T, name, script string) *Runner {
	d := t.TempDir()
	if err := os.WriteFile(filepath.Join(d, name), []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	return &Runner{Timeout: 5 * time.Second, Dirs: []string{d}}
}

func kind(err error) model.ErrKind {
	var e *model.CollectError
	if errors.As(err, &e) {
		return e.Kind
	}
	return ""
}

func TestRun(t *testing.T) {
	if out, err := fake(t, "ip", "echo $LC_ALL $*").Run(Neigh); err != nil || out != "C neigh show\n" {
		t.Error(out, err)
	}
	if _, err := fake(t, "x", "").Run(Neigh); kind(err) != model.ErrMissing {
		t.Error(err)
	}
	_, err := fake(t, "ip", "echo bad >&2; exit 3").Run(Neigh)
	var x *ExitError
	if kind(err) != model.ErrExit || !errors.As(err, &x) || x.Code != 3 || x.Stderr != "bad" {
		t.Error(err)
	}
	if _, err := fake(t, "ip", "echo Permission denied >&2; exit 1").Run(Neigh); kind(err) != model.ErrPermission {
		t.Error(err)
	}
}

func TestTimeout(t *testing.T) {
	r := fake(t, "ip", "exec sleep 10")
	r.Timeout = 200 * time.Millisecond
	start := time.Now()
	if _, err := r.Run(Neigh); kind(err) != model.ErrTimeout || time.Since(start) > 3*time.Second {
		t.Error(err, time.Since(start))
	}
}

func TestRejectsArguments(t *testing.T) {
	r := fake(t, "systemctl", "echo ran")
	for _, a := range []string{"--force", "a.service;reboot", "a b.service", "a.socket", ""} {
		if out, err := r.Run(ShowUnits, a); err == nil {
			t.Errorf("%q가 실행되었습니다: %s", a, out)
		}
	}
	if _, err := r.Run(UnitFiles, "a.service"); err == nil {
		t.Error("인자를 받지 않는 명령입니다")
	}
	if _, err := r.Run(ShowUnits, `systemd-fsck@dev-disk-by\x2duuid.service`); err != nil {
		t.Error(err)
	}
	if _, err := r.Run(ID(99)); err == nil {
		t.Error("허용 목록에 없는 명령입니다")
	}
}
