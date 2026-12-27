package report

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"linspect/internal/model"
)

// mermaid는 수집된 관계만으로 네트워크 구성도를 만든다. panic도 오류로 바꿔 보고서 생성을 막지 않는다.
func mermaid(s *model.Snapshot) (code string, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("내부 오류: %v", p)
		}
	}()
	if s.Interfaces.Err != nil {
		return "", errors.New("인터페이스 정보를 수집하지 못했습니다")
	}

	var b strings.Builder
	ids := map[string]string{}
	// node는 같은 key에 항상 같은 ID를 주고, 처음 볼 때만 노드를 정의한다.
	node := func(key, open, label, shut string) string {
		if id, ok := ids[key]; ok {
			return id
		}
		id := fmt.Sprintf("n%d", len(ids)+1)
		ids[key] = id
		fmt.Fprintf(&b, "    %s%s\"%s\"%s\n", id, open, label, shut)
		return id
	}
	edge := func(from, arrow, to string) { fmt.Fprintf(&b, "    %s %s %s\n", from, arrow, to) }

	b.WriteString("flowchart LR\n")
	hostname := "호스트명 확인 불가"
	if s.Host.Err == nil && s.Host.Data.Hostname != "" {
		hostname = s.Host.Data.Hostname
	}
	host := node("host", "[", label(hostname), "]")

	hasDefault := map[string]bool{}
	var defaults []model.Route
	if s.Routes.Err == nil {
		for _, r := range s.Routes.Data {
			if r.IsDefault() && r.Type == "unicast" && r.Dev != "" {
				hasDefault[r.Dev] = true
				defaults = append(defaults, r)
			}
		}
	}

	shown := map[string]bool{}
	for _, i := range s.Interfaces.Data {
		var addrs, nets []string
		for _, a := range i.Addrs {
			if a.Addr().IsLinkLocalUnicast() {
				continue
			}
			addrs = append(addrs, a.String())
			if a.Bits() < a.Addr().BitLen() {
				if n := a.Masked().String(); !slices.Contains(nets, n) {
					nets = append(nets, n)
				}
			}
		}
		idle := i.Kind == "virtual" && !i.Up && len(addrs) == 0 && i.Master == ""
		if i.Kind == "loopback" || idle || (strings.HasPrefix(i.Name, "veth") && len(addrs) == 0 && !hasDefault[i.Name]) {
			continue
		}
		shown[i.Name] = true
		id := node("if:"+i.Name, "[", label(append([]string{i.Name + " (" + orUnknown(i.Oper) + ")"}, addrs...)...), "]")
		if i.Master == "" {
			edge(host, "---", id)
		}
		for _, n := range nets {
			edge(id, "---", node("net:"+n, "([", label(n), "])"))
		}
	}
	if len(shown) == 0 {
		return "", errors.New("표시할 인터페이스가 없습니다")
	}
	for _, i := range s.Interfaces.Data {
		if !shown[i.Name] {
			continue
		}
		if shown[i.Master] {
			edge(ids["if:"+i.Master], `---|"구성원"|`, ids["if:"+i.Name])
		} else if i.Master != "" {
			edge(host, "---", ids["if:"+i.Name])
		}
		for _, l := range i.Lower {
			if shown[l] {
				edge(ids["if:"+i.Name], `---|"VLAN"|`, ids["if:"+l])
			}
		}
	}
	for _, r := range defaults {
		if r.Gateway != "" && shown[r.Dev] {
			edge(ids["if:"+r.Dev], `-->|"기본 경로"|`, node("gw:"+r.Gateway+"%"+r.Dev, "{{", label("게이트웨이", r.Gateway), "}}"))
		}
	}
	if s.DNS.Err == nil {
		servers := s.DNS.Data.Servers
		if len(s.DNS.Data.Upstream) > 0 {
			servers = s.DNS.Data.Upstream
		}
		for _, d := range servers {
			edge(host, `-.->|"DNS 설정"|`, node("dns:"+d, "[/", label("DNS", d), "/]"))
		}
	}
	return b.String(), nil
}

var labelEscaper = strings.NewReplacer("#", "#35;", `"`, "#quot;", "<", "#lt;", ">", "#gt;", "`", "#96;", "\n", " ", "\r", " ")

func label(parts ...string) string {
	out := make([]string, len(parts))
	for i, p := range parts {
		out[i] = labelEscaper.Replace(strings.ToValidUTF8(p, "?"))
	}
	return strings.Join(out, "<br/>")
}
