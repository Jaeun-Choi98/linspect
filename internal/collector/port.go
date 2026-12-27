package collector

import (
	"errors"
	"io/fs"
	"os"
	"slices"
	"strconv"
	"strings"

	"linspect/internal/model"
)

func (c *Collector) ports(r *model.Result[[]model.Port]) error {
	ss, err := c.sockets()
	if err != nil {
		return err
	}
	var listen []socket
	want := map[string]bool{}
	for _, s := range ss {
		tcp := strings.HasPrefix(s.proto, "tcp")
		// UDP에는 LISTEN 상태가 없으므로 원격 주소가 없는 바인딩된 소켓을 대기 중으로 본다.
		if (tcp && s.state == "0A") || (!tcp && s.state == "07" && s.local.Port() != 0 && s.remote.Port() == 0) {
			listen = append(listen, s)
			want[s.inode] = true
		}
	}
	owners, denied, err := c.socketOwners(want)
	if err != nil {
		return err
	}

	index := map[string]int{}
	for _, s := range listen {
		// SO_REUSEPORT로 같은 주소를 여러 소켓이 공유하면 한 줄로 합친다.
		key := s.proto + s.local.String()
		i, ok := index[key]
		if !ok {
			i = len(r.Data)
			index[key] = i
			r.Data = append(r.Data, model.Port{Proto: s.proto, Addr: s.local.Addr().String(), Port: s.local.Port()})
		}
		p := &r.Data[i]
		for _, pid := range owners[s.inode] {
			if !slices.Contains(p.PIDs, pid) {
				p.PIDs = append(p.PIDs, pid)
			}
			if n := c.readTrim("/proc/" + strconv.Itoa(pid) + "/comm"); n != "" && !slices.Contains(p.Names, n) {
				p.Names = append(p.Names, n)
			}
		}
	}
	missing := 0
	for i := range r.Data {
		p := &r.Data[i]
		slices.Sort(p.PIDs)
		if len(p.PIDs) > 0 {
			continue
		}
		if denied {
			p.OwnerErr = model.Errf(model.ErrPermission, "다른 사용자의 프로세스 정보")
			missing++
		} else {
			p.OwnerErr = model.Errf(model.ErrNoData, "소유 프로세스 없음(커널 소켓 등)")
		}
	}
	if missing > 0 {
		r.Partial = append(r.Partial, model.Errf(model.ErrPermission, "포트 "+strconv.Itoa(missing)+"개의 프로세스를 식별하지 못했습니다(root 권한 필요)"))
	}
	slices.SortStableFunc(r.Data, func(a, b model.Port) int {
		if x := strings.Compare(a.Proto[:3], b.Proto[:3]); x != 0 {
			return x
		}
		if a.Port != b.Port {
			return int(a.Port) - int(b.Port)
		}
		return strings.Compare(a.Proto+a.Addr, b.Proto+b.Addr)
	})
	return nil
}

// socketOwners는 /proc/PID/fd를 훑어 소켓 inode의 소유 프로세스를 찾는다.
func (c *Collector) socketOwners(want map[string]bool) (owners map[string][]int, denied bool, err error) {
	pids, err := c.pids()
	if err != nil {
		return nil, false, err
	}
	owners = map[string][]int{}
	denied = !slices.Contains(pids, 1) // hidepid로 숨겨진 프로세스가 있음
	for _, pid := range pids {
		dir := c.path("/proc/" + strconv.Itoa(pid) + "/fd")
		fds, err := os.ReadDir(dir)
		if errors.Is(err, fs.ErrPermission) {
			denied = true
		}
		for _, fd := range fds {
			link, err := os.Readlink(dir + "/" + fd.Name())
			if errors.Is(err, fs.ErrPermission) {
				denied = true
			}
			ino, ok := strings.CutPrefix(link, "socket:[")
			ino = strings.TrimSuffix(ino, "]")
			if ok && want[ino] && !slices.Contains(owners[ino], pid) {
				owners[ino] = append(owners[ino], pid)
			}
		}
	}
	return owners, denied, nil
}
