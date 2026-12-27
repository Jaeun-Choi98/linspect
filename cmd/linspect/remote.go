package main

import (
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"linspect/internal/remote"
	"linspect/internal/report"
)

// runRemote는 SSH로 서버 한 대를 점검하고 보고서를 이 컴퓨터에 저장한다.
func runRemote(args []string) int {
	fl := flag.NewFlagSet("remote", flag.ContinueOnError)
	fl.Usage = func() {
		fmt.Fprintln(fl.Output(), "사용법: linspect remote [옵션] [사용자@]호스트\n\n옵션(호스트보다 앞에 적습니다):")
		fl.PrintDefaults()
	}
	sudo := fl.Bool("sudo", false, "서버에서 sudo로 점검. 비밀번호가 필요하면 입력받음")
	port := fl.Int("port", 0, "SSH 포트 (기본값: ssh 설정을 따름)")
	configPath := fl.String("config", "", "이 컴퓨터의 설정 파일 경로 (기본값: 실행 파일 폴더의 env.ini, 없으면 내장 기본값)")
	out := fl.String("out", "", "이 컴퓨터의 보고서 저장 폴더 (설정 파일의 REPORT.DIR보다 우선)")
	if err := fl.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		return 2
	}
	if fl.NArg() != 1 || *port < 0 || *port > 65535 {
		fl.Usage()
		return 2
	}
	target := fl.Arg(0)
	hostDir, err := remote.HostDir(target)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	_, path, dir, err := setup(*configPath, *out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	conf, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintln(os.Stderr, "설정 오류:", err)
		return 1
	}
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "실행 파일 위치를 확인할 수 없습니다:", err)
		return 1
	}

	start := time.Now()
	fmt.Fprintf(os.Stderr, "%s에 접속합니다.\n", target)
	content, err := remote.Run(remote.Options{
		Target: target, Port: *port, Sudo: *sudo, BinDir: filepath.Dir(exe), Config: conf, AskPassword: readPassword,
	}, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "원격 점검 실패:", err)
		return 1
	}
	saved, err := report.Write(filepath.Join(dir, hostDir), start, content)
	if err != nil {
		fmt.Fprintln(os.Stderr, "보고서를 저장하지 못해 표준 출력으로 내보냅니다:", err)
		fmt.Print(content)
		return 1
	}
	fmt.Fprintln(os.Stderr, "보고서를 가져와 저장했습니다.")
	fmt.Println(saved)
	return 0
}
