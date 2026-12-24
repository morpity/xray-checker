package checker

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"xray-checker/models"
)

// probe — точка, у которой напрямую открыто то, что в open; hits — сколько раз трафик шёл через хосты.
func probe(t *testing.T, names ...string) (pc *ProxyChecker, open *atomic.Value, hits *atomic.Int64) {
	t.Helper()
	open = &atomic.Value{}
	open.Store("max")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			fmt.Fprint(w, "1.2.3.4")
			return
		}
		if site, direct := strings.CutPrefix(r.URL.Path, "/direct/"); direct && !strings.Contains(open.Load().(string), site) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Write(make([]byte, 100))
	}))
	t.Cleanup(srv.Close)
	port, hits := testSocks5(t)
	var proxies []*models.ProxyConfig
	for i, name := range names {
		// все хосты — на один порт socks: startPort + Index
		proxies = append(proxies, &models.ProxyConfig{Protocol: "socks", Server: fmt.Sprintf("10.0.0.%d", i), Port: 1080, Name: name, StableID: name})
	}
	censor := []string{srv.URL + "/direct/max", srv.URL + "/direct/youtube", srv.URL + "/direct/telegram"}
	return NewProxyChecker(proxies, port, srv.URL+"/ip", 5, "", []string{srv.URL + "/youtube"}, 5, 50, censor, 50, "download", 0), open, hits
}

func count(pc *ProxyChecker, via string) (n int) {
	for _, p := range pc.GetProxies() {
		for _, c := range pc.GetDownloadChecksByStableID(p.StableID) {
			if c.Via == via {
				n++
			}
		}
	}
	return n
}

// Ловит: негодная точка (YouTube или Telegram открыт напрямую) гоняет трафик через хосты; в отчёте нет
// прямых проверок — дашборд принял бы её за старый checker и покрасил все хосты; сеть снова режет, а
// хосты в этом же проходе не проверены — ложный «Недоступен».
func TestUnfitProbeDoesNotCheckHosts(t *testing.T) {
	for _, site := range []string{"youtube", "telegram"} {
		t.Run(site, func(t *testing.T) {
			pc, open, hits := probe(t, "a", "b", "c", "d", "e", "f", "g")
			open.Store("max " + site)
			for run := 1; run <= 2; run++ {
				pc.CheckAllProxies()
				if hits.Load() != 0 || count(pc, "xray") != 0 || !pc.Unfit() {
					t.Fatalf("проход %d: через хосты %d соединений, проверок %d, негодная=%t", run, hits.Load(), count(pc, "xray"), pc.Unfit())
				}
				if n := count(pc, "direct"); n != directChecksPerRun*3 {
					t.Fatalf("проход %d: прямых проверок %d, ждали %d", run, n, directChecksPerRun*3)
				}
			}

			open.Store("max")
			pc.CheckAllProxies()
			if pc.Unfit() || count(pc, "xray") != 7 || count(pc, "direct") != directChecksPerRun*3 {
				t.Fatalf("сеть снова режет: негодная=%t, через хосты %d из 7, прямых %d", pc.Unfit(), count(pc, "xray"), count(pc, "direct"))
			}
			if ok, _, _, _ := pc.GetProxyResultByStableID("g"); !ok {
				t.Fatal("рабочий хост не online в первом же проходе годной точки")
			}
		})
	}
}

// Ловит: годная точка стала негодной, а хосты всё проверяются (узнаёт на одном проходе, со следующего — нет).
func TestProbeBecomesUnfit(t *testing.T) {
	pc, open, hits := probe(t, "a", "b")
	pc.CheckAllProxies()
	open.Store("max youtube")
	pc.CheckAllProxies()
	before := hits.Load()
	if !pc.Unfit() || before == 0 {
		t.Fatalf("негодная=%t, соединений через хосты %d", pc.Unfit(), before)
	}
	pc.CheckAllProxies()
	if hits.Load() != before {
		t.Fatalf("негодная точка сходила через хосты ещё %d раз", hits.Load()-before)
	}
}

// Ловит: не открылось ничего (нет интернета) или прошло меньше половины проверок — а точка признана негодной.
func TestOpensBlockedSitesRule(t *testing.T) {
	round := func(ok bool) []DownloadCheck {
		return []DownloadCheck{{URL: "https://www.YouTube.com/", Success: ok}, {URL: "https://max.ru/", Success: true}}
	}
	for _, c := range []struct {
		rounds [][]DownloadCheck
		want   bool
	}{
		{nil, false},
		{[][]DownloadCheck{round(false), round(false)}, false},
		{[][]DownloadCheck{round(true), round(false)}, true},
		{[][]DownloadCheck{round(true), round(false), round(false)}, false},
	} {
		if got := opensBlockedSites(c.rounds); got != c.want {
			t.Errorf("%v: %t, ждали %t", c.rounds, got, c.want)
		}
	}
}

// Ловит: LTE-хост между своими проверками шлёт старые прямые проверки — «Точки проверки» полчаса
// показывают прошлую сеть.
func TestLTEDoesNotRepeatOldDirectChecks(t *testing.T) {
	pc, _, hits := probe(t, "x [LTE]")
	pc.SetLTE("[LTE]", 3, 2, "", 0)
	pc.CheckAllProxies()
	before := hits.Load()
	if count(pc, "direct") != 3 || count(pc, "xray") != 1 {
		t.Fatalf("первый проход: прямых %d, через хост %d", count(pc, "direct"), count(pc, "xray"))
	}
	pc.CheckAllProxies()
	if count(pc, "direct") != 0 || count(pc, "xray") != 1 || hits.Load() != before {
		t.Fatalf("пропуск: прямых %d, через хост %d, соединений +%d", count(pc, "direct"), count(pc, "xray"), hits.Load()-before)
	}
}

// Ловит: точка с двумя продами шлёт прямые проверки только у первого — other считался бы без них рабочим
// всегда, а таблица точек у него была бы пустой; или качает их отдельно для каждого прода (лишний трафик).
func TestDirectChecksSharedByProds(t *testing.T) {
	names := []string{"n1", "n2", "n3", "n4", "n5", "n6", "o1", "o2", "o3", "o4", "o5", "o6"}
	for _, unfit := range []bool{false, true} {
		pc, open, _ := probe(t, names...)
		var rounds atomic.Int64
		direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			rounds.Add(1)
			w.Write(make([]byte, 100))
		}))
		defer direct.Close()
		pc.censorURL = append(pc.censorURL, direct.URL)
		if unfit {
			open.Store("max youtube")
		}
		for _, p := range pc.GetProxies() {
			p.Prod = map[byte]string{'n': "npvpn", 'o': "other"}[p.Name[0]]
		}
		for run := 1; run <= 2; run++ {
			pc.CheckAllProxies()
			got := map[string]int{}
			for _, p := range pc.GetProxies() {
				for _, c := range pc.GetDownloadChecksByStableID(p.StableID) {
					if c.Via == "direct" && c.URL == direct.URL {
						got[p.Prod]++
					}
				}
			}
			if got["npvpn"] != directChecksPerRun || got["other"] != directChecksPerRun {
				t.Errorf("негодная=%t, проход %d: прямых проверок по продам %v, ждали по %d", unfit, run, got, directChecksPerRun)
			}
			if n := rounds.Load(); n != int64(run*directChecksPerRun) {
				t.Errorf("негодная=%t, проход %d: сходили напрямую %d раз, ждали %d", unfit, run, n, run*directChecksPerRun)
			}
		}
	}
}
