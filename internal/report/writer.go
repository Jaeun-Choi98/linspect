package report

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"
)

// Write는 실행 시각별 새 디렉터리에 보고서를 저장한다. 기존 보고서는 덮어쓰지 않는다.
// 보고서에는 서버 구성 정보가 담기므로 실행한 사용자만 읽을 수 있게 한다.
func Write(base string, at time.Time, content string) (string, error) {
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	name := at.Format("2006-01-02_15-04-05")
	dir := filepath.Join(base, name)
	for i := 2; ; i++ {
		err := os.Mkdir(dir, 0o700)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
		dir = filepath.Join(base, fmt.Sprintf("%s_%d", name, i)) // 같은 초에 여러 번 실행한 경우
	}
	path := filepath.Join(dir, "inspection.md")
	err := writeFile(path, content)
	if err != nil { // 디스크 공간 부족 등으로 잘린 보고서를 남기지 않는다
		os.Remove(path)
		os.Remove(dir)
		return "", err
	}
	return path, nil
}

func writeFile(path, content string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(content)
	return errors.Join(werr, f.Sync(), f.Close())
}
