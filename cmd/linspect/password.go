package main

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
)

// readPassword는 터미널에서 화면 표시 없이 한 줄을 입력받는다.
// 표준 입출력이 파일이나 파이프여도 동작하도록 터미널을 직접 연다.
func readPassword(prompt string) (string, error) {
	in, out, err := openTerminal()
	if err != nil {
		return "", fmt.Errorf("sudo 비밀번호를 입력받을 터미널이 없습니다: %w", err)
	}

	// 입력 중 중단되어도 터미널의 화면 표시를 되돌린 뒤 끝낸다.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sig)
	if err := setEcho(in, false); err != nil {
		return "", fmt.Errorf("비밀번호 입력을 숨길 수 없어 중단합니다: %w", err)
	}
	defer func() {
		setEcho(in, true)
		fmt.Fprintln(out)
	}()

	fmt.Fprint(out, prompt)
	type input struct {
		text string
		err  error
	}
	ch := make(chan input, 1)
	go func() {
		s, err := bufio.NewReader(in).ReadString('\n')
		ch <- input{strings.TrimRight(s, "\r\n"), err}
	}()
	select {
	case <-sig:
		return "", errors.New("비밀번호 입력을 취소했습니다")
	case v := <-ch:
		if v.err != nil || v.text == "" {
			return "", errors.New("비밀번호가 입력되지 않았습니다")
		}
		return v.text, nil
	}
}
