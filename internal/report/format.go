package report

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	timeLayout = "2006-01-02 15:04:05"
	unknown    = "확인 불가"
)

func comma[T ~int | ~uint64](n T) string {
	s := strconv.FormatUint(uint64(n), 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func bytesIEC(n float64) string {
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}
	i := 0
	for n >= 1024 && i < len(units)-1 {
		n /= 1024
		i++
	}
	if i == 0 {
		return fmt.Sprintf("%.0f B", n)
	}
	return fmt.Sprintf("%.1f %s", n, units[i])
}

func size(n uint64) string { return bytesIEC(float64(n)) }

func pct(p *float64) string {
	if p == nil {
		return unknown
	}
	return fmt.Sprintf("%.1f%%", *p)
}

func orUnknown(s string) string {
	if s == "" {
		return unknown
	}
	return s
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func uptime(d time.Duration) string {
	m := int(d.Minutes())
	return fmt.Sprintf("%s일 %d시간 %d분", comma(m/1440), m/60%24, m%60)
}

var cellEscaper = strings.NewReplacer(`\`, `\\`, "|", `\|`, "`", "\\`", "*", `\*`, "_", `\_`, "[", `\[`, "]", `\]`,
	"~", `\~`, "&", "&amp;", "<", "&lt;", ">", "&gt;")

// cell은 수집한 문자열이 표나 문서 구조를 깨뜨리지 않게 한다.
func cell(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	return cellEscaper.Replace(s)
}
