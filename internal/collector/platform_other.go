//go:build !linux

package collector

import "errors"

// 개발 장비에서 테스트를 빌드하기 위한 대체 구현이다. 점검은 Linux에서만 동작한다.
var errNotLinux = errors.New("Linux에서만 지원합니다")

func statfs(string) (fsStat, error) { return fsStat{}, errNotLinux }
func machine() (string, error)      { return "", errNotLinux }
