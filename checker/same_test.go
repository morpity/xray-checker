package checker

import (
	"fmt"
	"testing"

	"xray-checker/models"
)

// Ловит: одинаковые хосты качаются каждый (лишний трафик); второй остаётся без результата или с чужим;
// хост, у которого отличается только пароль, приняли за тот же; второй прод остался без прямых проверок —
// по ним ingest решает, рабочая ли точка.
func TestSameHostIsCheckedOnce(t *testing.T) {
	pc, _, hits := probe(t, "a", "b", "c", "d")
	ps := pc.GetProxies()
	for i, p := range ps {
		p.Server, p.Prod = "10.0.0.1", []string{"npvpn", "npvpn", "other", "npvpn"}[i]
	}
	ps[3].Password = "x"
	for run := 1; run <= 2; run++ {
		before := hits.Load()
		pc.CheckAllProxies()
		// у каждого проверенного хоста — сайт и выходной IP
		if n := hits.Load() - before; n != 2*2 {
			t.Fatalf("проход %d: соединений через хосты %d, ждали 4: a (за b и c) и d", run, n)
		}
		for i, p := range ps {
			online, _, _, found := pc.GetProxyResultByStableID(p.StableID)
			xray, direct := 0, 0
			for _, c := range pc.GetDownloadChecksByStableID(p.StableID) {
				if c.Via == "direct" {
					direct++
				} else {
					xray++
				}
			}
			if !found || !online || xray != 1 || direct != 3 || pc.GetExitIPByStableID(p.StableID) != "1.2.3.4" {
				t.Errorf("проход %d, %s (%d): online %t, через хост %d, прямых %d, выход %q", run, p.Name, i, online, xray, direct, pc.GetExitIPByStableID(p.StableID))
			}
		}
	}
	// упал — упали все его имена, а не только проверенный
	pc.startPort = 1
	pc.CheckAllProxies()
	for _, p := range ps {
		if online, _, _, _ := pc.GetProxyResultByStableID(p.StableID); online {
			t.Errorf("%s: сервер лежит, а хост online", p.Name)
		}
	}
}

// Ловит: LTE и обычное имя у одного сервера — проверяется то обычное, то LTE, смотря кто первый в подписке,
// и дорогой хост качают каждый проход.
func TestSameHostPrefersLTE(t *testing.T) {
	for _, names := range [][]string{{"x", "x [LTE]", "y"}, {"x [LTE]", "x", "y"}} {
		var ps []*models.ProxyConfig
		for i, name := range names {
			ps = append(ps, &models.ProxyConfig{Server: map[bool]string{true: "y", false: "x"}[name == "y"], Name: name, Index: i})
		}
		first, twins := groupSame(ps, "[LTE]")
		got := ""
		for _, p := range first {
			got += fmt.Sprintf("%s+%d ", p.Name, len(twins[p]))
		}
		if got != "x [LTE]+1 y+0 " {
			t.Errorf("%v: %s", names, got)
		}
	}
}
