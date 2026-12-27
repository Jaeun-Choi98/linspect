package collector

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"linspect/internal/model"
	"linspect/internal/runner"
)

const showBatch = 200

// services는 유닛 파일 목록을 기준으로 등록된 서비스를 모두 확인하고,
// 유닛 파일 없이 메모리에만 올라온 서비스(not-found, 인스턴스 등)를 더한다.
func (c *Collector) services(r *model.Result[[]model.Service]) error {
	if !c.exists("/run/systemd/system") {
		return model.Errf(model.ErrUnsupported, "systemd로 부팅된 환경이 아닙니다")
	}
	files, err := c.run.Run(runner.UnitFiles)
	if err != nil {
		return err
	}
	enabled := map[string]string{}
	var names []string
	for _, l := range lines(files) {
		if f := strings.Fields(l); len(f) >= 2 && strings.HasSuffix(f[0], ".service") {
			enabled[f[0]] = f[1]
			names = append(names, f[0])
		}
	}

	// 상세 조회가 실패해도 쓸 수 있도록 list-units 결과를 함께 보관한다.
	loaded := map[string]model.Service{}
	units, err := c.run.Run(runner.Units)
	if err != nil {
		r.Partial = append(r.Partial, model.AsCollectError(err))
	}
	for _, l := range lines(units) {
		f := strings.Fields(l)
		if len(f) > 0 && !strings.HasSuffix(f[0], ".service") { // 구버전의 실패 표시(●)
			f = f[1:]
		}
		if len(f) < 4 {
			continue
		}
		loaded[f[0]] = model.Service{Unit: f[0], Load: f[1], Active: f[2], Sub: f[3], Description: strings.Join(f[4:], " ")}
		if _, ok := enabled[f[0]]; !ok {
			names = append(names, f[0])
		}
	}
	if len(names) == 0 {
		return parseErr("systemctl 출력에서 서비스를 찾지 못했습니다")
	}
	slices.Sort(names)

	details := map[string]model.Service{}
	var query []string
	templates := 0
	for _, n := range names {
		if strings.HasSuffix(n, "@.service") { // 템플릿은 인스턴스가 아니므로 실행 상태가 없다
			templates++
			continue
		}
		query = append(query, n)
	}
	for part := range slices.Chunk(query, showBatch) {
		out, err := c.run.Run(runner.ShowUnits, part...)
		if err != nil {
			r.Partial = append(r.Partial, model.AsCollectError(err))
			continue
		}
		got := parseShow(out)
		if len(got) != len(part) {
			r.Partial = append(r.Partial, parseErr("systemctl show: %d개를 요청했으나 %d개를 받았습니다", len(part), len(got)).(*model.CollectError))
			continue
		}
		for i, n := range part { // 별칭은 Id가 다르므로 요청 순서로 연결한다
			details[n] = got[i]
		}
	}

	for _, n := range names {
		s, ok := details[n]
		if !ok {
			s = loaded[n]
		}
		s.Unit = n
		if e := enabled[n]; e != "" {
			s.Enabled = e
		}
		r.Data = append(r.Data, s)
	}
	if templates > 0 {
		r.Notes = append(r.Notes, fmt.Sprintf("템플릿 유닛(이름이 @.service로 끝남) %d개는 직접 실행되지 않아 동작 상태가 없습니다.", templates))
	}
	return nil
}

func parseShow(text string) []model.Service {
	var out []model.Service
	for _, block := range strings.Split(strings.TrimSpace(text), "\n\n") {
		var s model.Service
		for _, l := range lines(block) {
			k, v, _ := strings.Cut(l, "=")
			switch k {
			case "Id":
				s.Unit = v
			case "Description":
				s.Description = v
			case "LoadState":
				s.Load = v
			case "ActiveState":
				s.Active = v
			case "SubState":
				s.Sub = v
			case "UnitFileState":
				s.Enabled = v
			case "MainPID":
				s.MainPID, _ = strconv.Atoi(v)
			}
		}
		if s.Unit != "" {
			out = append(out, s)
		}
	}
	return out
}
