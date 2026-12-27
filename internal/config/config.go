// Package config는 env.ini를 읽고 검증한다.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
)

// Threshold는 주의와 위험 기준이다. 값이 기준 이상이면 해당 상태로 판정한다.
type Threshold struct{ Warn, Crit float64 }

// Target은 통신을 확인할 내부 대상이다. Port가 0이면 ping으로 확인한다.
type Target struct {
	Addr netip.Addr
	Port uint16
}

func (t Target) String() string {
	if t.Port == 0 {
		return t.Addr.String()
	}
	return netip.AddrPortFrom(t.Addr, t.Port).String()
}

type Config struct {
	ReportDir string
	Interval  time.Duration
	Timeout   time.Duration

	CPU, Load, Memory, Swap, Disk, Inode, NetErr Threshold

	Targets []Target
}

// Default의 임계값은 예시값이며 env.ini로 조정한다.
func Default() *Config {
	return &Config{
		ReportDir: "./reports",
		Interval:  3 * time.Second,
		Timeout:   10 * time.Second,
		CPU:       Threshold{80, 90},
		Load:      Threshold{1, 2},
		Memory:    Threshold{80, 90},
		Swap:      Threshold{50, 80},
		Disk:      Threshold{80, 90},
		Inode:     Threshold{80, 90},
		NetErr:    Threshold{1, 100},
	}
}

// Load는 설정 파일을 읽는다. required가 false이면 파일이 없을 때 기본값을 반환한다.
func Load(path string, required bool) (*Config, error) {
	c := Default()
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) && !required {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()

	section := ""
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if n == 1 {
			line = strings.TrimPrefix(line, "\ufeff")
		}
		if i := strings.IndexAny(line, "#;"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = line[1 : len(line)-1]
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: KEY=VALUE 형식이 아닙니다", path, n)
		}
		key := section + "." + strings.TrimSpace(k)
		if err := c.set(key, strings.TrimSpace(v)); err != nil {
			return nil, fmt.Errorf("%s:%d: %s: %w", path, n, key, err)
		}
	}
	return c, sc.Err()
}

func (c *Config) set(key, v string) (err error) {
	switch key {
	case "REPORT.DIR":
		if v == "" {
			return errors.New("값이 비어 있습니다")
		}
		c.ReportDir = v
	case "COLLECT.INTERVAL":
		c.Interval, err = seconds(v, 60)
	case "COLLECT.TIMEOUT":
		c.Timeout, err = seconds(v, 120)
	case "THRESHOLD.CPU":
		c.CPU, err = threshold(v, 100)
	case "THRESHOLD.LOAD":
		c.Load, err = threshold(v, math.MaxFloat64)
	case "THRESHOLD.MEMORY":
		c.Memory, err = threshold(v, 100)
	case "THRESHOLD.SWAP":
		c.Swap, err = threshold(v, 100)
	case "THRESHOLD.DISK":
		c.Disk, err = threshold(v, 100)
	case "THRESHOLD.INODE":
		c.Inode, err = threshold(v, 100)
	case "THRESHOLD.NETERR":
		c.NetErr, err = threshold(v, math.MaxFloat64)
	case "NETWORK.TARGETS":
		c.Targets, err = targets(v)
	default:
		return errors.New("알 수 없는 설정 키입니다")
	}
	return err
}

func seconds(v string, max int) (time.Duration, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > max {
		return 0, fmt.Errorf("1~%d 사이의 정수여야 합니다: %q", max, v)
	}
	return time.Duration(n) * time.Second, nil
}

func threshold(v string, max float64) (Threshold, error) {
	w, c, ok := strings.Cut(v, ",")
	warn, err1 := strconv.ParseFloat(strings.TrimSpace(w), 64)
	crit, err2 := strconv.ParseFloat(strings.TrimSpace(c), 64)
	// NaN은 모든 비교가 거짓이므로 성립해야 하는 조건을 부정하는 방식으로 검사한다.
	if !ok || err1 != nil || err2 != nil || !(warn > 0 && warn < crit && crit <= max) {
		return Threshold{}, fmt.Errorf("\"주의,위험\" 형식이고 0 < 주의 < 위험이어야 합니다(비율은 100 이하): %q", v)
	}
	return Threshold{warn, crit}, nil
}

func targets(v string) ([]Target, error) {
	var out []Target
	for _, s := range strings.Split(v, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, Target{Addr: a})
			continue
		}
		ap, err := netip.ParseAddrPort(s)
		if err != nil || ap.Port() == 0 {
			return nil, fmt.Errorf("IP 또는 IP:포트 형식이 아닙니다: %q", s)
		}
		out = append(out, Target{Addr: ap.Addr(), Port: ap.Port()})
	}
	return out, nil
}
