package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func load(t *testing.T, s string) (*Config, error) {
	p := filepath.Join(t.TempDir(), "env.ini")
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p, true)
}

func TestExampleMatchesDefault(t *testing.T) {
	c, err := Load("../../example.env.ini", true)
	if err != nil || !reflect.DeepEqual(c, Default()) {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestValid(t *testing.T) {
	c, err := load(t, "[COLLECT]\r\nINTERVAL = 5 # 주석\r\n[THRESHOLD]\nDISK=70, 85.5\n[NETWORK]\nTARGETS=10.0.0.1, 10.0.0.2:443, [::1]:53\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Interval != 5*time.Second || c.Disk != (Threshold{70, 85.5}) || len(c.Targets) != 3 || c.Targets[2].String() != "[::1]:53" {
		t.Fatalf("%+v", c)
	}
}

func TestInvalid(t *testing.T) {
	for _, s := range []string{
		"[COLLECT]\nINTERVAL=0", "[COLLECT]\nINTERVAL=x", "[THRESHOLD]\nCPU=90,80", "[THRESHOLD]\nCPU=90", "[THRESHOLD]\nCPU=80,101",
		"[THRESHOLD]\nCPU=NaN,90", "[THRESHOLD]\nCPU=80,NaN", "[THRESHOLD]\nUNKNOWN=1,2", "[NETWORK]\nTARGETS=-c1", "[NETWORK]\nTARGETS=$(reboot)", "[REPORT]\nDIR=", "abc",
	} {
		if _, err := load(t, s); err == nil {
			t.Errorf("%q: 오류가 나야 합니다", s)
		}
	}
	missing := filepath.Join(t.TempDir(), "none")
	if _, err := Load(missing, true); err == nil {
		t.Error("명시한 파일이 없으면 오류여야 합니다")
	}
	if _, err := Load(missing, false); err != nil {
		t.Error(err)
	}
}
