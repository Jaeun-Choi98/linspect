// Package remote는 SSH로 서버 한 대에 접속해 점검을 실행하고 보고서를 가져온다.
package remote

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

const (
	readyMark     = "LINSPECT-READY "
	askMark       = "ASK-PASSWORD" // 준비 응답에 붙으면 sudo 비밀번호가 필요하다는 뜻
	maxReportSize = 64 << 20
)

// 원격 스크립트의 종료 코드. ssh 자체의 오류는 255다.
var exitMessages = map[int]string{
	90:  "서버에 실행 가능한 임시 폴더를 만들 수 없습니다(/tmp, /var/tmp, 홈 폴더 모두 실패)",
	91:  "이 서버의 OS나 아키텍처에 맞는 실행 파일이 없습니다",
	92:  "실행 파일이 완전히 전송되지 않았습니다(서버의 디스크 공간을 확인하십시오)",
	93:  "서버에 sudo가 설치되어 있지 않습니다. root로 접속하거나 -sudo 없이 실행하십시오",
	94:  "sudo 인증에 실패했습니다. 비밀번호가 틀렸거나 이 계정에 sudo 권한이 없습니다",
	255: "SSH 접속에 실패했거나 연결이 끊어졌습니다",
}

type Options struct {
	Target string // [사용자@]호스트 또는 ~/.ssh/config의 별칭
	Port   int    // 0이면 ssh 설정을 따른다
	Sudo   bool
	BinDir string // linspect-amd64, linspect-arm64가 있는 폴더
	Config []byte // 서버에서 사용할 env.ini 내용

	// AskPassword는 서버의 sudo가 비밀번호를 요구할 때만 호출된다.
	AskPassword func(prompt string) (string, error)
}

// '-'로 시작하는 값이 ssh 옵션으로 해석되지 않도록 사용자와 호스트의 첫 글자를 제한한다.
var targetPattern = regexp.MustCompile(`^(?:[A-Za-z0-9_][A-Za-z0-9._-]*@)?([A-Za-z0-9:][A-Za-z0-9._:%-]*)$`)

// HostDir은 보고서를 서버별로 나눠 저장할 폴더 이름이다. 대상 형식이 잘못되면 오류를 반환한다.
func HostDir(target string) (string, error) {
	m := targetPattern.FindStringSubmatch(target)
	if m == nil {
		return "", fmt.Errorf("[사용자@]호스트 형식이 아닙니다: %q", target)
	}
	return strings.NewReplacer(":", "_", "%", "_").Replace(m[1]), nil
}

// script는 원격에서 실행할 셸 스크립트다. 로그인 셸이 csh나 fish여도 동작하도록
// 한 줄로 만들고 작은따옴표와 느낌표를 쓰지 않는다. 역슬래시는 printf의 \n에만 쓴다.
func script(sizes map[string]int64, configSize int, sudo bool) string {
	arch := ""
	for _, a := range []struct{ uname, name string }{{"x86_64", "amd64"}, {"aarch64", "arm64"}} {
		if n, ok := sizes[a.name]; ok {
			arch += fmt.Sprintf("Linux/%s) a=%s; n=%d;; ", a.uname, a.name, n)
		}
	}
	run := `"$d/linspect" -stdout -config "$d/env.ini"`
	check, auth, start := "", "", run+" </dev/null;"
	if sudo {
		// 비밀번호는 셸 내장 printf로 전달하므로 프로세스 목록과 파일에 남지 않는다.
		// 틀렸을 때 계정이 잠기지 않도록 한 번만 시도한다.
		const pass = `printf "%s\n" "$p" | sudo -S -p "" `
		check = `command -v sudo >/dev/null || exit 93; sudo -n true </dev/null 2>/dev/null || q=` + askMark + `;`
		auth = `if [ -n "$q" ]; then IFS= read -r p || exit 94; ` + pass + `true || exit 94; fi;`
		start = `if [ -n "$q" ]; then ` + pass + run + `; else sudo -n ` + run + ` </dev/null; fi;`
	}
	return strings.Join([]string{
		`umask 077; d=; q=;`,
		`clean() { if [ -n "$d" ]; then rm -rf "$d"; fi; };`,
		`trap clean EXIT; trap "exit 129" HUP INT TERM;`,
		`case "$(uname -s)/$(uname -m)" in ` + arch + `*) uname -sm >&2; exit 91;; esac;`,
		check,
		// /tmp가 noexec로 마운트된 서버가 있으므로 실제로 실행되는 폴더를 고른다.
		`for b in "${TMPDIR:-/tmp}" /var/tmp "$HOME"; do`,
		`d=$(mktemp -d "$b/linspect.XXXXXXXX" 2>/dev/null) || { d=; continue; };`,
		`echo : >"$d/t"; chmod 700 "$d/t"; if "$d/t" 2>/dev/null; then break; fi; rm -rf "$d"; d=; done;`,
		`[ -n "$d" ] || exit 90;`,
		`echo "` + readyMark + `$a $q";`,
		auth,
		// head가 파이프를 필요 이상 읽는 구현도 있으므로 모두 받아 크기를 확인한 뒤 나눈다.
		`cat >"$d/all" || exit 92; [ "$(wc -c <"$d/all")" -eq "$((n + ` + strconv.Itoa(configSize) + `))" ] || exit 92;`,
		`head -c "$n" "$d/all" >"$d/linspect" && tail -c "+$((n + 1))" "$d/all" >"$d/env.ini" || exit 92; rm -f "$d/all";`,
		`chmod 700 "$d/linspect";`,
		start + ` exit $?`,
	}, " ")
}

// Run은 SSH 연결 하나로 전송, 실행, 회수, 임시 파일 삭제를 처리하고 보고서를 반환한다.
// SSH 인증과 호스트 키 확인은 ssh가 터미널에서 직접 처리한다.
// 이 프로그램은 sudo 비밀번호만 입력받아 암호화된 연결로 전달하고 어디에도 저장하지 않는다.
func Run(o Options, stderr *os.File) (string, error) {
	if _, err := HostDir(o.Target); err != nil {
		return "", err
	}
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		return "", errors.New("ssh 명령을 찾을 수 없습니다")
	}
	bins := map[string][]byte{}
	sizes := map[string]int64{}
	for _, a := range []string{"amd64", "arm64"} {
		b, err := os.ReadFile(filepath.Join(o.BinDir, "linspect-"+a))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		bins[a], sizes[a] = b, int64(len(b))
	}
	if len(bins) == 0 {
		return "", fmt.Errorf("서버로 보낼 linspect-amd64 또는 linspect-arm64가 %s에 없습니다", o.BinDir)
	}

	args := []string{"-T", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=15", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes"}
	if o.Port != 0 {
		args = append(args, "-p", strconv.Itoa(o.Port))
	}
	cmd := exec.Command(ssh, append(args, o.Target, "exec sh -c '"+script(sizes, len(o.Config), o.Sudo)+"'")...)
	cmd.Stderr = stderr
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	report, ioErr := exchange(stdin, stdout, bins, o)
	if ioErr != nil {
		stdin.Close()
		io.Copy(io.Discard, io.LimitReader(stdout, maxReportSize))
		stdout.Close()
	}
	err = cmd.Wait()
	var pe *passwordError
	if errors.As(ioErr, &pe) {
		return "", pe
	}
	// 전송 오류보다 원격 종료 코드가 원인을 더 정확하게 알려준다.
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if m, ok := exitMessages[ee.ExitCode()]; ok {
				return "", errors.New(m)
			}
			return "", fmt.Errorf("서버에서 점검 프로그램이 실패했습니다(종료 코드 %d)", ee.ExitCode())
		}
		return "", err
	}
	return report, ioErr
}

// passwordError는 비밀번호를 입력받지 못한 오류다. 이때의 원격 종료 코드는 결과일 뿐 원인이 아니다.
type passwordError struct{ error }

func exchange(stdin io.WriteCloser, stdout io.Reader, bins map[string][]byte, o Options) (string, error) {
	// 로그인 스크립트가 출력한 내용은 준비 표시가 나올 때까지 버린다.
	r := bufio.NewReader(io.LimitReader(stdout, maxReportSize))
	arch, ask := "", false
	for arch == "" {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", errors.New("서버에서 준비 응답을 받지 못했습니다")
		}
		if a, ok := strings.CutPrefix(line, readyMark); ok {
			arch, a, _ = strings.Cut(strings.TrimSpace(a), " ")
			ask = a == askMark
		}
	}
	bin, ok := bins[arch]
	if !ok {
		return "", fmt.Errorf("서버가 알 수 없는 아키텍처를 응답했습니다: %q", arch)
	}
	if ask {
		if !o.Sudo {
			return "", errors.New("서버가 요청하지 않은 sudo 비밀번호를 요구했습니다")
		}
		p, err := o.AskPassword(o.Target + "의 sudo 비밀번호: ")
		if err != nil {
			return "", &passwordError{err}
		}
		if _, err := io.WriteString(stdin, p+"\n"); err != nil {
			return "", fmt.Errorf("비밀번호 전달 실패: %w", err)
		}
	}
	for _, b := range [][]byte{bin, o.Config} {
		if _, err := stdin.Write(b); err != nil {
			return "", fmt.Errorf("실행 파일 전송 실패: %w", err)
		}
	}
	if err := stdin.Close(); err != nil {
		return "", err
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(string(b), "# ") {
		return "", errors.New("서버가 보낸 내용이 점검 보고서가 아닙니다")
	}
	return string(b), nil
}
