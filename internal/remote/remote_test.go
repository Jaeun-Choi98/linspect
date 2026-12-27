package remote

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o755); err != nil {
		t.Fatal(err)
	}
}

// fakeSudo는 FAKE_PASS가 있으면 비밀번호를 요구한다. 시도 횟수를 FAKE_LOG에 남긴다.
const fakeSudo = `#!/bin/sh
case $1 in
-n) [ -z "$FAKE_PASS" ] || exit 1; shift;;
-S) IFS= read -r p; echo try >>"$FAKE_LOG"; [ "$p" = "$FAKE_PASS" ] || exit 1; shift 3;;
esac
exec "$@"
`

// setup은 원격 명령을 로컬 셸에서 실행하는 가짜 ssh와 Linux로 응답하는 uname을 만든다.
func setup(t *testing.T, login, inspector string) (Options, string) {
	if runtime.GOOS == "windows" {
		t.Skip("sh가 필요합니다")
	}
	bin, tmp, dist := t.TempDir(), t.TempDir(), t.TempDir()
	write(t, filepath.Join(bin, "ssh"), "#!/bin/sh\n"+login+"\nfor c; do :; done\nexec sh -c \"$c\"\n")
	write(t, filepath.Join(bin, "uname"), "#!/bin/sh\ncase $1 in -s) echo Linux;; -m) echo ${FAKE_ARCH:-x86_64};; *) echo Linux;; esac\n")
	write(t, filepath.Join(bin, "sudo"), fakeSudo)
	write(t, filepath.Join(dist, "linspect-amd64"), "#!/bin/sh\n"+inspector+"\n")
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("TMPDIR", tmp)
	return Options{Target: "ops@srv", BinDir: dist, Config: []byte("[COLLECT]\nINTERVAL=1\n")}, tmp
}

func run(t *testing.T, o Options) (string, error) {
	null, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	return Run(o, null)
}

func assertClean(t *testing.T, tmp string) {
	t.Helper()
	if es, _ := os.ReadDir(tmp); len(es) > 0 {
		t.Errorf("임시 파일이 남았습니다: %v", es)
	}
}

func TestRun(t *testing.T) {
	for _, sudo := range []bool{false, true} {
		o, tmp := setup(t, "echo '# 로그인 안내문'", `echo "# 보고서 $1 $2"; cat "$3"`)
		o.Sudo = sudo
		got, err := run(t, o)
		if err != nil || got != "# 보고서 -stdout -config\n[COLLECT]\nINTERVAL=1\n" {
			t.Errorf("sudo=%v: %q, %v", sudo, got, err)
		}
		assertClean(t, tmp)
	}
}

func TestRunFailures(t *testing.T) {
	for name, tc := range map[string]struct{ env, login, inspector, want string }{
		"ssh 접속 실패": {"", "exit 255", "", exitMessages[255]},
		"아키텍처 불일치":  {"FAKE_ARCH", "", "", exitMessages[91]},
		"점검 실패":     {"", "", "echo '# 일부'; exit 1", "종료 코드 1"},
		"보고서가 아님":   {"", "", "echo x", "점검 보고서가 아닙니다"},
	} {
		t.Run(name, func(t *testing.T) {
			o, tmp := setup(t, tc.login, tc.inspector)
			if tc.env != "" {
				t.Setenv(tc.env, "riscv64")
			}
			if out, err := run(t, o); err == nil || out != "" || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%q, %v", out, err)
			}
			assertClean(t, tmp)
		})
	}
}

func TestSudoPassword(t *testing.T) {
	const pass = ` p@ss w"or\d\n$x'!%s 한글 `
	canceled := errors.New("취소")
	for name, tc := range map[string]struct {
		input    string
		inputErr error
		want     string // 빈 값이면 성공
		tries    int
	}{
		"맞는 비밀번호": {pass, nil, "", 2}, // 확인 한 번, 실행 한 번
		"틀린 비밀번호": {"x", nil, exitMessages[94], 1},
		"입력 취소":   {"", canceled, "취소", 0},
	} {
		t.Run(name, func(t *testing.T) {
			o, tmp := setup(t, "", `echo "# 보고서"; cat "$3"`)
			log := filepath.Join(t.TempDir(), "log")
			t.Setenv("FAKE_PASS", pass)
			t.Setenv("FAKE_LOG", log)
			o.Sudo = true
			o.AskPassword = func(string) (string, error) { return tc.input, tc.inputErr }
			out, err := run(t, o)
			if tc.want == "" && (err != nil || out != "# 보고서\n"+string(o.Config)) {
				t.Errorf("%q, %v", out, err)
			}
			if tc.want != "" && (err == nil || out != "" || err.Error() != tc.want) {
				t.Errorf("%q, %v", out, err)
			}
			if b, _ := os.ReadFile(log); strings.Count(string(b), "try") != tc.tries {
				t.Errorf("sudo 시도 %q, 기대값 %d번", b, tc.tries)
			}
			assertClean(t, tmp)
		})
	}
}

func TestHostDir(t *testing.T) {
	for in, want := range map[string]string{"root@10.0.0.1": "10.0.0.1", "web-01": "web-01", "a@fe80::1%eth0": "fe80__1_eth0"} {
		if got, err := HostDir(in); err != nil || got != want {
			t.Errorf("%q: %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"", "-oProxyCommand=x", "a@-x", "..", "a@..", "a b", "a/b", "a@b;c", "a@", "-l@x"} {
		if _, err := HostDir(in); err == nil {
			t.Errorf("%q가 허용되었습니다", in)
		}
	}
}

func TestScriptQuoting(t *testing.T) {
	s := script(map[string]int64{"amd64": 1, "arm64": 2}, 3, true)
	if strings.ContainsAny(strings.ReplaceAll(s, `\n`, ""), "'\\!\n") {
		t.Error("로그인 셸에 따라 다르게 해석되는 문자가 있습니다")
	}
}
