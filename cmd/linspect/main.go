// linspect는 Linux 서버를 읽기 전용으로 점검하고 Markdown 보고서를 만든다.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"runtime"

	"linspect/internal/analyzer"
	"linspect/internal/collector"
	"linspect/internal/config"
	"linspect/internal/report"
)

// 종료 코드: 0은 보고서 저장 완료(점검 결과의 상태와 무관), 1은 치명적 오류, 2는 잘못된 사용법
func main() {
	if len(os.Args) > 1 && os.Args[1] == "remote" {
		os.Exit(runRemote(os.Args[2:]))
	}
	os.Exit(run())
}

func run() int {
	configPath := flag.String("config", "", "설정 파일 경로 (기본값: 실행 파일 폴더의 env.ini, 없으면 내장 기본값)")
	out := flag.String("out", "", "보고서 저장 폴더 (설정 파일의 REPORT.DIR보다 우선)")
	toStdout := flag.Bool("stdout", false, "보고서를 파일로 저장하지 않고 표준 출력으로 내보냄")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "사용법:\n  linspect [옵션]                         이 서버를 점검\n  linspect remote [옵션] [사용자@]호스트  SSH로 서버를 점검하고 보고서를 가져옴\n\n옵션:")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "알 수 없는 인자입니다: %q\n", flag.Args())
		return 2
	}
	if *toStdout && *out != "" {
		fmt.Fprintln(os.Stderr, "-stdout과 -out은 함께 쓸 수 없습니다.")
		return 2
	}
	if runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, "로컬 점검은 Linux에서만 실행할 수 있습니다. 다른 서버를 점검하려면 remote 명령을 사용하십시오.")
		return 1
	}

	cfg, _, dir, err := setup(*configPath, *out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}

	fmt.Fprintln(os.Stderr, "점검을 시작합니다.")
	snap := collector.New(cfg, os.Stderr).Collect()
	if snap.OS.Err == nil && !snap.OS.Data.Supported {
		fmt.Fprintf(os.Stderr, "경고: %s은(는) 지원 대상(Ubuntu, RHEL 계열)이 아닙니다. 가능한 항목만 점검했습니다.\n", snap.OS.Data.Name)
	}
	result := analyzer.Analyze(snap, cfg)
	content := report.Render(snap, result, cfg)

	if *toStdout {
		if _, err := fmt.Print(content); err != nil {
			fmt.Fprintln(os.Stderr, "보고서를 출력하지 못했습니다:", err)
			return 1
		}
		fmt.Fprintf(os.Stderr, "전체 결과: %s (%s)\n", result.Overall(), analyzer.Counts(result.Findings))
		return 0
	}
	saved, err := report.Write(dir, snap.Start, content)
	if err != nil {
		// 점검 결과를 잃지 않도록 표준 출력으로 내보낸다.
		fmt.Fprintln(os.Stderr, "보고서를 저장하지 못해 표준 출력으로 내보냅니다:", err)
		fmt.Print(content)
		return 1
	}
	fmt.Fprintf(os.Stderr, "전체 결과: %s (%s)\n보고서가 저장되었습니다.\n", result.Overall(), analyzer.Counts(result.Findings))
	fmt.Println(saved)
	return 0
}

// setup은 설정을 읽고 설정 파일 경로와 보고서 저장 폴더를 정한다.
func setup(configPath, out string) (cfg *config.Config, path, dir string, err error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, "", "", fmt.Errorf("실행 파일 위치를 확인할 수 없습니다: %w", err)
	}
	base := filepath.Dir(exe)
	path = configPath
	if path == "" {
		path = filepath.Join(base, "env.ini")
	}
	cfg, err = config.Load(path, configPath != "")
	if err != nil {
		return nil, "", "", fmt.Errorf("설정 오류: %w", err)
	}
	dir = out
	if dir == "" {
		dir = cfg.ReportDir
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(base, dir)
		}
	}
	return cfg, path, dir, nil
}
