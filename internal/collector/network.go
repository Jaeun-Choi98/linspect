package collector

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"linspect/internal/config"
	"linspect/internal/model"
	"linspect/internal/runner"
)

func interfaceAddrs() (map[string][]netip.Prefix, error) {
	ifs, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := map[string][]netip.Prefix{}
	for _, i := range ifs {
		as, err := i.Addrs()
		if err != nil {
			return nil, err
		}
		for _, a := range as {
			if p, err := netip.ParsePrefix(a.String()); err == nil {
				out[i.Name] = append(out[i.Name], p)
			}
		}
	}
	return out, nil
}

func (c *Collector) interfaces(r *model.Result[[]model.Interface]) error {
	const base = "/sys/class/net"
	es, err := os.ReadDir(c.path(base))
	if err != nil {
		return err
	}
	addrs, err := c.addrs()
	if err != nil {
		r.Partial = append(r.Partial, model.Errf(model.ErrRead, "IP 주소: "+err.Error()))
	}
	for _, e := range es {
		name := e.Name()
		dir := base + "/" + name
		if !c.exists(dir + "/flags") { // bonding_masters 같은 일반 파일
			continue
		}
		i := model.Interface{
			Name: name, MAC: c.readTrim(dir + "/address"), Oper: c.readTrim(dir + "/operstate"),
			Addrs: addrs[name],
		}
		if flags, err := strconv.ParseUint(c.readTrim(dir+"/flags"), 0, 32); err == nil {
			i.Up = flags&1 != 0
		} else {
			r.Partial = append(r.Partial, model.Errf(model.ErrParse, name+" 활성화 상태"))
		}
		i.MTU, _ = strconv.Atoi(c.readTrim(dir + "/mtu"))
		devtype := ""
		for _, l := range lines(c.readTrim(dir + "/uevent")) {
			if v, ok := strings.CutPrefix(l, "DEVTYPE="); ok {
				devtype = v
			}
		}
		switch {
		case c.readTrim(dir+"/type") == "772":
			i.Kind = "loopback"
		case devtype != "":
			i.Kind = devtype // bridge, bond, vlan, wlan 등
		case c.exists(dir + "/device"):
			i.Kind = "ethernet"
		default:
			i.Kind = "virtual"
		}
		if m, err := os.Readlink(c.path(dir + "/master")); err == nil {
			i.Master = m[strings.LastIndexByte(m, '/')+1:]
		}
		if i.Kind == "vlan" {
			for _, n := range c.names(dir) {
				if l, ok := strings.CutPrefix(n, "lower_"); ok {
					i.Lower = append(i.Lower, l)
				}
			}
		}
		r.Data = append(r.Data, i)
	}
	return nil
}

func (c *Collector) routes(r *model.Result[[]model.Route]) error {
	v4, err := c.run.Run(runner.RouteV4)
	if err == nil {
		r.Data = parseIPRoute(v4, false)
	} else {
		// /proc는 다중 경로(ECMP) 중 첫 번째만 보여주므로 ip 명령이 없을 때만 쓴다.
		text, perr := c.read("/proc/net/route")
		if perr != nil {
			return err
		}
		if r.Data, perr = parseProcRoute(text); perr != nil {
			return perr
		}
		r.Notes = append(r.Notes, "ip 명령을 사용할 수 없어 /proc에서 읽었습니다("+err.Error()+"). 다중 경로는 첫 번째 경로만 표시됩니다.")
	}
	if !c.exists("/proc/net/if_inet6") {
		return nil // IPv6 비활성화
	}
	v6, err := c.run.Run(runner.RouteV6)
	if err == nil {
		r.Data = append(r.Data, parseIPRoute(v6, true)...)
		return nil
	}
	text, perr := c.read("/proc/net/ipv6_route")
	if perr != nil {
		r.Partial = append(r.Partial, model.Errf(model.ErrRead, "IPv6 라우팅: "+perr.Error()))
		return nil
	}
	rs, perr := parseProcRoute6(text)
	if perr != nil {
		r.Partial = append(r.Partial, model.AsCollectError(perr))
	}
	r.Data = append(r.Data, rs...)
	return nil
}

// parseIPRoute는 "ip -o route show" 출력을 읽는다. -o는 nexthop 줄바꿈을 '\'로 바꾼다.
func parseIPRoute(text string, v6 bool) []model.Route {
	types := []string{"unicast", "local", "broadcast", "multicast", "anycast", "throw", "unreachable", "prohibit", "blackhole", "nat"}
	var out []model.Route
	for _, l := range lines(text) {
		parts := strings.Split(l, `\`)
		f := strings.Fields(parts[0])
		rt := model.Route{Type: "unicast", V6: v6}
		if len(f) > 1 && slices.Contains(types, f[0]) {
			rt.Type, f = f[0], f[1:]
		}
		if len(f) == 0 {
			continue
		}
		rt.Dest = f[0]
		routeAttrs(&rt, f[1:])
		hops := 0
		for _, p := range parts[1:] {
			h := strings.Fields(p)
			if len(h) == 0 || h[0] != "nexthop" {
				continue
			}
			nr := rt
			routeAttrs(&nr, h[1:])
			out = append(out, nr)
			hops++
		}
		if hops == 0 {
			out = append(out, rt)
		}
	}
	return out
}

func routeAttrs(rt *model.Route, f []string) {
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "via":
			i++
			if (f[i] == "inet6" || f[i] == "inet") && i+1 < len(f) {
				i++
			}
			rt.Gateway = f[i]
		case "dev":
			i++
			rt.Dev = f[i]
		case "metric":
			i++
			rt.Metric = f[i]
		}
	}
}

func parseProcRoute(text string) ([]model.Route, error) {
	var out []model.Route
	for i, l := range lines(text) {
		if i == 0 {
			continue
		}
		f := strings.Fields(l)
		if len(f) < 8 {
			return nil, parseErr("/proc/net/route: %q", l)
		}
		dst, e1 := hexAddr(f[1])
		gw, e2 := hexAddr(f[2])
		mask, e3 := hexAddr(f[7])
		flags, e4 := strconv.ParseUint(f[3], 16, 32)
		if err := errors.Join(e1, e2, e3, e4); err != nil {
			return nil, parseErr("/proc/net/route: %v", err)
		}
		m := mask.As4()
		bits, _ := net.IPMask(m[:]).Size()
		rt := model.Route{Dest: netip.PrefixFrom(dst, bits).String(), Dev: f[0], Metric: f[6], Type: "unicast"}
		if bits == 0 {
			rt.Dest = "default"
		}
		if flags&0x2 != 0 { // RTF_GATEWAY
			rt.Gateway = gw.String()
		}
		if flags&0x200 != 0 { // RTF_REJECT
			rt.Type = "unreachable"
		}
		out = append(out, rt)
	}
	return out, nil
}

func parseProcRoute6(text string) ([]model.Route, error) {
	var out []model.Route
	for _, l := range lines(text) {
		f := strings.Fields(l)
		if len(f) < 10 {
			return out, parseErr("/proc/net/ipv6_route: %q", l)
		}
		d, e1 := hex.DecodeString(f[0])
		g, e2 := hex.DecodeString(f[4])
		bits, e3 := strconv.ParseUint(f[1], 16, 8)
		metric, e4 := strconv.ParseUint(f[5], 16, 32)
		flags, e5 := strconv.ParseUint(f[8], 16, 32)
		if err := errors.Join(e1, e2, e3, e4, e5); err != nil {
			return out, parseErr("/proc/net/ipv6_route: %v", err)
		}
		dst, ok1 := netip.AddrFromSlice(d)
		gw, ok2 := netip.AddrFromSlice(g)
		if !ok1 || !ok2 {
			return out, parseErr("/proc/net/ipv6_route: %q", l)
		}
		// 로컬 주소, 멀티캐스트, 거부 경로는 ip route의 기본 출력에도 나오지 않는다.
		if flags&0x80000000 != 0 || flags&0x200 != 0 || dst.IsMulticast() || f[9] == "lo" {
			continue
		}
		rt := model.Route{Dest: netip.PrefixFrom(dst, int(bits)).String(), Dev: f[9], Metric: strconv.FormatUint(metric, 10), Type: "unicast", V6: true}
		if bits == 0 {
			rt.Dest = "default"
		}
		if flags&0x2 != 0 {
			rt.Gateway = gw.String()
		}
		out = append(out, rt)
	}
	return out, nil
}

func (c *Collector) dns(r *model.Result[model.DNS]) error {
	text, err := c.read("/etc/resolv.conf")
	if err != nil {
		return err
	}
	var d model.DNS
	d.Servers, d.Search = parseResolv(text)
	// systemd-resolved의 로컬 스텁 주소만으로는 실제 DNS 서버를 알 수 없다.
	if slices.Contains(d.Servers, "127.0.0.53") || slices.Contains(d.Servers, "127.0.0.54") {
		up, err := c.read("/run/systemd/resolve/resolv.conf")
		if err != nil {
			e := model.AsCollectError(err)
			r.Partial = append(r.Partial, model.Errf(e.Kind, "systemd-resolved 상위 DNS: "+e.Msg))
		} else {
			d.Upstream, _ = parseResolv(up)
		}
	}
	r.Data = d
	return nil
}

func parseResolv(text string) (servers, search []string) {
	for _, l := range lines(text) {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "nameserver":
			servers = append(servers, f[1])
		case "search", "domain":
			search = f[1:]
		}
	}
	return
}

func (c *Collector) neighbors(r *model.Result[[]model.Neighbor]) error {
	out, err := c.run.Run(runner.Neigh)
	if err == nil {
		r.Data = parseNeigh(out)
		return nil
	}
	text, perr := c.read("/proc/net/arp")
	if perr != nil {
		return err
	}
	for i, l := range lines(text) {
		f := strings.Fields(l)
		if i == 0 || len(f) < 6 {
			continue
		}
		n := model.Neighbor{IP: f[0], MAC: f[3], Dev: f[5], State: "COMPLETE"}
		if flags, err := strconv.ParseUint(f[2], 0, 32); err != nil || flags&0x2 == 0 {
			n.MAC, n.State = "", "INCOMPLETE"
		}
		r.Data = append(r.Data, n)
	}
	r.Notes = append(r.Notes, "ip 명령을 사용할 수 없어 /proc/net/arp에서 읽었습니다("+err.Error()+"). IPv6 Neighbor는 포함되지 않습니다.")
	return nil
}

func parseNeigh(text string) []model.Neighbor {
	var out []model.Neighbor
	for _, l := range lines(text) {
		f := strings.Fields(l)
		n := model.Neighbor{IP: f[0], State: f[len(f)-1]}
		for i := 1; i+1 < len(f); i++ {
			switch f[i] {
			case "dev":
				n.Dev = f[i+1]
			case "lladdr":
				n.MAC = f[i+1]
			}
		}
		out = append(out, n)
	}
	return out
}

type socket struct {
	proto         string // tcp, tcp6, udp, udp6
	local, remote netip.AddrPort
	state         string // /proc의 16진수 상태 코드
	inode         string
}

func hexAddr(s string) (netip.Addr, error) {
	b, err := hex.DecodeString(s)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.Addr{}, parseErr("주소 %q", s)
	}
	// /proc/net은 32비트 단위의 호스트 바이트 순서(리틀 엔디언)로 기록한다.
	for i := 0; i < len(b); i += 4 {
		binary.BigEndian.PutUint32(b[i:], binary.LittleEndian.Uint32(b[i:]))
	}
	a, _ := netip.AddrFromSlice(b)
	return a, nil
}

func hexAddrPort(s string) (netip.AddrPort, error) {
	a, p, ok := strings.Cut(s, ":")
	addr, err := hexAddr(a)
	port, err2 := strconv.ParseUint(p, 16, 16)
	if !ok || err != nil || err2 != nil {
		return netip.AddrPort{}, parseErr("소켓 주소 %q", s)
	}
	return netip.AddrPortFrom(addr, uint16(port)), nil
}

func (c *Collector) sockets() ([]socket, error) {
	var out []socket
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		text, err := c.read("/proc/net/" + proto)
		if errors.Is(err, fs.ErrNotExist) && strings.HasSuffix(proto, "6") {
			continue // IPv6 비활성화
		}
		if err != nil {
			return nil, err
		}
		for i, l := range lines(text) {
			if i == 0 {
				continue
			}
			f := strings.Fields(l)
			if len(f) < 10 {
				return nil, parseErr("/proc/net/%s: %q", proto, l)
			}
			local, e1 := hexAddrPort(f[1])
			remote, e2 := hexAddrPort(f[2])
			if err := errors.Join(e1, e2); err != nil {
				return nil, err
			}
			out = append(out, socket{proto, local, remote, f[3], f[9]})
		}
	}
	return out, nil
}

var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
	"06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN",
	"0B": "CLOSING", "0C": "NEW_SYN_RECV",
}

func (c *Collector) connections(r *model.Result[model.Connections]) error {
	ss, err := c.sockets()
	if err != nil {
		return err
	}
	d := model.Connections{TCP: map[string]int{}}
	peers := map[string]int{}
	for _, s := range ss {
		if strings.HasPrefix(s.proto, "udp") {
			if s.state == "01" {
				d.UDPConnected++
			} else {
				d.UDPUnconnected++
			}
			continue
		}
		name := tcpStates[s.state]
		if name == "" {
			name = "0x" + s.state
		}
		d.TCP[name]++
		if name == "ESTABLISHED" {
			peers[s.remote.Addr().Unmap().String()]++
		}
	}
	for a, n := range peers {
		d.Peers = append(d.Peers, model.Peer{Addr: a, Count: n})
	}
	slices.SortFunc(d.Peers, func(a, b model.Peer) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return strings.Compare(a.Addr, b.Addr)
	})
	r.Data = d
	return nil
}

func (c *Collector) reach(r *model.Result[[]model.Reach]) error {
	if len(c.cfg.Targets) == 0 {
		return model.Errf(model.ErrUnsupported, "설정된 통신 확인 대상(NETWORK.TARGETS)이 없습니다")
	}
	r.Data = make([]model.Reach, len(c.cfg.Targets))
	var wg sync.WaitGroup
	for i, t := range c.cfg.Targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.Data[i] = c.reachOne(t)
		}()
	}
	wg.Wait()
	return nil
}

func (c *Collector) reachOne(t config.Target) model.Reach {
	res := model.Reach{Target: t.String()}
	if t.Port != 0 {
		res.Method = "TCP 연결"
		start := time.Now()
		conn, err := net.DialTimeout("tcp", t.String(), min(c.cfg.Timeout, 3*time.Second))
		if err != nil {
			res.Detail = err.Error()
			return res
		}
		conn.Close()
		res.OK, res.Detail = true, "연결 성공 ("+time.Since(start).Round(100*time.Microsecond).String()+")"
		return res
	}
	res.Method = "ping"
	_, err := c.run.Run(runner.Ping, t.Addr.String())
	var xe *runner.ExitError
	switch {
	case err == nil:
		res.OK, res.Detail = true, "응답 있음"
	case errors.As(err, &xe) && xe.Code == 1: // 1은 무응답, 2는 ping 자체의 오류
		res.Detail = "응답 없음(ICMP가 차단된 경우에도 무응답입니다)"
	default:
		res.Err = model.AsCollectError(err)
	}
	return res
}
