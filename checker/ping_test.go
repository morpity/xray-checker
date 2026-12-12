package checker

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xray-checker/models"
)

// Сайт для пинга:
//
//	/204       — 204 сразу, как generate_204
//	/slow      — 204 через 300 мс
//	/500       — 500
//	/redirect  — 302 на /target; /target считает, сколько раз до него дошли
func pingSite(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	var target atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/204":
			w.WriteHeader(http.StatusNoContent)
		case "/slow":
			time.Sleep(300 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		case "/500":
			w.WriteHeader(http.StatusInternalServerError)
		case "/redirect":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/target":
			target.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &target
}

// Ловит: пинг без тайм-аута (медленный хост проходит), успех при HTTP-ошибке,
// переход по перенаправлению (INCY не идёт по нему, 3xx — уже ответ).
func TestCheckByPingResult(t *testing.T) {
	site, target := pingSite(t)
	client := &http.Client{Transport: &http.Transport{}}
	timeout := 100 * time.Millisecond

	cases := []struct {
		name, path  string
		ok          bool
		errContains string
	}{
		{"204 сразу — прошёл", "/204", true, ""},
		{"302 — прошёл, по перенаправлению не идём", "/redirect", true, ""},
		{"500 — не прошёл", "/500", false, "HTTP status: 500"},
		{"ответ позже тайм-аута — не прошёл", "/slow", false, "Client.Timeout"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := checkByPing(client, site+c.path, timeout)
			if r.Success != c.ok || r.URL != site+c.path || r.Bytes != 0 {
				t.Fatalf("%+v", r)
			}
			if c.errContains == "" && r.Error != "" || !strings.Contains(r.Error, c.errContains) {
				t.Fatalf("ошибка %q, ждали %q", r.Error, c.errContains)
			}
			if r.Total <= 0 || r.Total > 250*time.Millisecond {
				t.Fatalf("Total %v: ждали > 0 и не дольше тайм-аута с запасом", r.Total)
			}
		})
	}
	if n := target.Load(); n != 0 {
		t.Errorf("до /target дошли %d раз: пинг пошёл по перенаправлению", n)
	}
}

// Один хост, download через тестовый SOCKS5, сайт скачивается всегда; пинг — pingPath
// (пусто — SetPing не вызываем). Один проход CheckAllProxies.
func runPing(t *testing.T, pingPath string) (bool, time.Duration, []DownloadCheck, int64) {
	t.Helper()
	site := testSite(t).URL
	ping, _ := pingSite(t)
	port, conns := testSocks5(t)
	p := &models.ProxyConfig{Protocol: "socks", Server: "10.0.0.1", Port: 1080, Name: "host", StableID: "id", Index: 0}
	pc := NewProxyChecker([]*models.ProxyConfig{p}, port, site+"/ip", 5, "", []string{site + "/bytes/100"}, 5, 50, nil, 0, "download", 0)
	if pingPath != "" {
		pc.SetPing(ping+pingPath, 100*time.Millisecond)
	}
	pc.CheckAllProxies()

	online, latency, _, found := pc.GetProxyResultByStableID("id")
	if !found {
		t.Fatal("результата нет")
	}
	return online, latency, pc.GetDownloadChecksByStableID("id"), conns.Load()
}

// Ловит: пинг не влияет на online (случай LTE #1 — сайты скачиваются, а ответа ждать
// дольше тайм-аута), пинг мимо прокси, пинг в начале списка (задержка хоста стала бы
// временем пинга), пинг при выключенной настройке.
func TestPingDecidesOnline(t *testing.T) {
	t.Run("сайт скачался, пинг медленный → offline", func(t *testing.T) {
		online, _, checks, _ := runPing(t, "/slow")
		if online {
			t.Fatalf("ждали offline, checks=%+v", checks)
		}
		if len(checks) != 2 || !checks[0].Success || checks[1].Success || checks[1].Via != "xray" || !strings.HasSuffix(checks[1].URL, "/slow") {
			t.Fatalf("checks=%+v: ждали сайт ok, затем пинг через xray fail", checks)
		}
	})

	t.Run("сайт скачался, пинг быстрый → online, задержка — сайта", func(t *testing.T) {
		online, latency, checks, conns := runPing(t, "/204")
		if !online {
			t.Fatalf("ждали online, checks=%+v", checks)
		}
		if len(checks) != 2 || !checks[1].Success || checks[1].Via != "xray" {
			t.Fatalf("checks=%+v: ждали сайт ok, затем пинг через xray ok", checks)
		}
		if conns != 3 {
			t.Errorf("через SOCKS прошло %d соединений, ждали 3: сайт и 2 попытки пинга (2 удачных — исход ясен)", conns)
		}
		if latency != checks[0].TTFB {
			t.Errorf("задержка %v, ждали TTFB сайта %v", latency, checks[0].TTFB)
		}
	})

	t.Run("пинг выключен → только сайты, как раньше", func(t *testing.T) {
		online, _, checks, _ := runPing(t, "")
		if !online || len(checks) != 1 {
			t.Fatalf("online=%v checks=%+v: ждали online и одну проверку сайта", online, checks)
		}
	})
}

// pingSeq отвечает по порядку запросов: 'f' — сразу 204, 's' — дольше тайм-аута пинга.
func pingSeq(t *testing.T, seq string) (string, *atomic.Int64) {
	t.Helper()
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(n.Add(1)) - 1
		if i < len(seq) && seq[i] == 's' {
			time.Sleep(300 * time.Millisecond)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &n
}

// Ловит: пинг снова одной попыткой (тестеры из одной сети расходятся из-за одного медленного
// ответа), успех по одной удачной из трёх (LTE #1 стал бы зелёным), лишние попытки после ясного
// исхода, ошибка без счёта попыток.
func TestPingMajorityOfAttempts(t *testing.T) {
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	cases := []struct {
		seq      string
		ok       bool
		requests int64
	}{
		{"ff", true, 2},  // 2 удачных — третья не нужна
		{"sff", true, 3}, // один медленный ответ проход не валит
		{"fsf", true, 3},
		{"ss", false, 2},  // 2 провала — третья не нужна
		{"fss", false, 3}, // одна удачная из трёх — провал
		{"sfs", false, 3},
	}
	for _, c := range cases {
		t.Run(c.seq, func(t *testing.T) {
			url, n := pingSeq(t, c.seq)
			r := checkByPingMajority(client, url, 100*time.Millisecond)
			if r.Success != c.ok {
				t.Errorf("успех=%v, ждали %v (ошибка %q)", r.Success, c.ok, r.Error)
			}
			if got := n.Load(); got != c.requests {
				t.Errorf("попыток %d, ждали %d", got, c.requests)
			}
			if !c.ok && !strings.HasPrefix(r.Error, "ping ") {
				t.Errorf("ошибка %q: ждали счёт попыток «ping N/M ok: …»", r.Error)
			}
		})
	}
}
