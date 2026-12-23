package checker

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"xray-checker/models"
)

// Ловит: сайты снова качаются каждый проход; через лежащий хост они качаются каждый проход; хост упал или
// ожил, а сайты не проверили; «раз в 5 минут» при проходе в 2 минуты превращается в «раз в 6».
func TestSitesSchedule(t *testing.T) {
	for _, tc := range []struct{ name, answers, want string }{
		{"работает", "+++++++++++", "S..S.S..S.S"},
		{"упал", "++-------", "S.S..S.S."},
		{"упал и ожил", "+----+++++", "SS..SS..S."},
	} {
		pc := &ProxyChecker{}
		pc.SetSitesEvery(5 * time.Minute)
		key, now := proxyMetricLabels{name: "x"}, time.Now()
		var prev *proxyResult
		got := ""
		for _, a := range tc.answers {
			if pc.sitesNow(key, prev, pc.sitesDue(key, now), a == '+', now) {
				got += "S"
			} else {
				got += "."
			}
			prev = &proxyResult{status: a == '+'}
			now = now.Add(2 * time.Minute)
		}
		if got != tc.want {
			t.Errorf("%s: %s, ждали %s", tc.name, got, tc.want)
		}
	}
	pc := &ProxyChecker{} // 0 — каждый проход
	for range 3 {
		if !pc.sitesDue(proxyMetricLabels{}, time.Now()) {
			t.Error("PROXY_SITES_EVERY=0, а сайты не качаются")
		}
	}
}

// Ловит: хост лежит, а через него каждый проход качаются сайты и спрашивается выходной IP; хост ожил, а
// online поставлен по старым сайтам или старая неудача сайта держит его offline; сайты пропали из отчёта —
// Lifetime счёл бы конфиг мёртвым; через рабочий хост каждый проход спрашивается выходной IP. То же у LTE.
func TestSitesOnlyWhenNeeded(t *testing.T) {
	for _, name := range []string{"x", "x [LTE]"} {
		t.Run(name, func(t *testing.T) {
			var siteHits, ipHits atomic.Int64
			var pingDown, siteDown atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				down := false
				switch r.URL.Path {
				case "/ip":
					ipHits.Add(1)
					w.Write([]byte("1.2.3.4"))
					return
				case "/ping":
					down = pingDown.Load()
				case "/site":
					siteHits.Add(1)
					down = siteDown.Load()
				}
				if down {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				w.Write(make([]byte, 100))
			}))
			defer srv.Close()
			port, _ := testSocks5(t)
			p := &models.ProxyConfig{Protocol: "socks", Server: "10.0.0.1", Port: 1080, Name: name, StableID: "x"}
			pc := NewProxyChecker([]*models.ProxyConfig{p}, port, srv.URL+"/ip", 5, "", []string{srv.URL + "/site"}, 5, 50, nil, 50, "download", 0)
			pc.SetPing([]string{srv.URL + "/ping"}, time.Second)
			pc.SetSitesEvery(time.Hour)
			pc.SetLTE("[LTE]", 1, 100, "", 0)

			step := func(what string, pingOK, siteOK, wantOnline, wantSites bool) {
				t.Helper()
				pingDown.Store(!pingOK)
				siteDown.Store(!siteOK)
				s0, i0 := siteHits.Load(), ipHits.Load()
				pc.CheckAllProxies()
				want := int64(0)
				if wantSites {
					want = 1
				}
				online, _, _, _ := pc.GetProxyResultByStableID("x")
				// сам checker раз в проход спрашивает и свой IP, мимо хоста
				if s, i := siteHits.Load()-s0, ipHits.Load()-i0; s != want || i != want+1 {
					t.Errorf("%s: сайты %d, IP %d, ждали %d и %d", what, s, i, want, want+1)
				}
				if online != wantOnline {
					t.Errorf("%s: online=%t", what, online)
				}
				if n := count(pc, "xray"); n != 2 {
					t.Errorf("%s: в отчёте %d проверок, ждали сайт и пинг", what, n)
				}
			}
			step("первый проход", true, true, true, true)
			step("работает", true, true, true, false)
			step("упал", false, false, false, true)
			step("лежит", false, false, false, false)
			step("ожил", true, true, true, true)
			step("снова работает", true, true, true, false)
			step("снова упал, сайты живы", false, true, false, true)
			step("пинг ожил, сайт сломался", true, false, false, true)
			step("пинг есть, сайта нет", true, false, false, true)
			step("сайт ожил", true, true, true, true)
		})
	}
}

// Ловит: читаем 17 КБ, а большая страница всё равно приходит через хост куском в 100+ КБ (сервер шлёт вперёд,
// не дожидаясь чтения); порог набирается распакованными байтами (в сети было бы меньше).
func TestBigPageIsNotPushedAhead(t *testing.T) {
	var sent atomic.Int64
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 || r.Header.Get("Accept-Encoding") != "" {
			t.Errorf("%s, сжатие %q", r.Proto, r.Header.Get("Accept-Encoding"))
		}
		for range 300 {
			if _, err := w.Write(make([]byte, 1000)); err != nil {
				return
			}
			if http.NewResponseController(w).Flush() != nil {
				return
			}
			sent.Add(1000)
		}
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	tr := hostTransport(nil)
	tr.TLSClientConfig, tr.ForceAttemptHTTP2 = &tls.Config{InsecureSkipVerify: true}, true
	client := &http.Client{Transport: tr}

	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond) // ничего не читаем: сервер шлёт, пока разрешает окно
	if n := sent.Load(); n == 0 || n > siteWindow {
		t.Errorf("сервер прислал вперёд %d байт, ждали до %d", n, siteWindow)
	}
	resp.Body.Close()

	pc := &ProxyChecker{downloadTimeout: 5}
	if c := pc.checkByDownload(client, srv.URL, 17000); !c.Success || c.Bytes < 17000 {
		t.Errorf("с окном 17 КБ не скачались: %+v", c)
	}
}
