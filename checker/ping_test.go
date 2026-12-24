package checker

import (
	"encoding/binary"
	"io"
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

// Один хост, download через тестовый SOCKS5, сайт скачивается всегда; пинг — адреса pingPaths
// на тестовом сервере пинга ("" — пустой адрес, как PROXY_PING_URL=""). Один проход CheckAllProxies.
func runPing(t *testing.T, pingPaths ...string) (bool, time.Duration, []DownloadCheck, int64) {
	t.Helper()
	site := testSite(t).URL
	ping, _ := pingSite(t)
	port, conns := testSocks5(t)
	p := &models.ProxyConfig{Protocol: "socks", Server: "10.0.0.1", Port: 1080, Name: "host", StableID: "id", Index: 0}
	pc := NewProxyChecker([]*models.ProxyConfig{p}, port, site+"/ip", 5, "", []string{site + "/bytes/100"}, 5, 50, nil, 0, "download", 0)
	var urls []string
	for _, p := range pingPaths {
		if p == "" {
			urls = append(urls, "")
		} else {
			urls = append(urls, ping+p)
		}
	}
	pc.SetPing(urls, 100*time.Millisecond)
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
			t.Errorf("через SOCKS прошло %d соединений, ждали 3: сайт, одна попытка пинга (прошла — вторая не нужна) и IP выхода", conns)
		}
		if latency != checks[0].TTFB {
			t.Errorf("задержка %v, ждали TTFB сайта %v", latency, checks[0].TTFB)
		}
	})

	// Ловит: второй адрес пинга не проверяется или не влияет на online.
	t.Run("два адреса пинга, второй медленный → offline, две проверки пинга", func(t *testing.T) {
		online, _, checks, _ := runPing(t, "/204", "/slow")
		if online {
			t.Fatalf("ждали offline, checks=%+v", checks)
		}
		if len(checks) != 3 || !checks[1].Success || !strings.HasSuffix(checks[1].URL, "/204") ||
			checks[2].Success || !strings.HasSuffix(checks[2].URL, "/slow") || checks[2].Via != "xray" {
			t.Fatalf("checks=%+v: ждали сайт, пинг /204 ok, пинг /slow через xray fail", checks)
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

// Ловит: первая попытка прошла, а трафик тратится на вторую; один медленный ответ сразу валит проход
// (тестеры из одной сети расходились); после провала первой хватает одной удачной из трёх; лишние
// попытки после ясного исхода; ошибка без счёта попыток.
func TestPingMajorityOfAttempts(t *testing.T) {
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	cases := []struct {
		seq      string
		ok       bool
		requests int64
	}{
		{"f", true, 1},    // первая прошла — вторая не нужна
		{"sff", true, 3},  // один медленный ответ проход не валит
		{"ss", false, 2},  // 2 провала — третья не нужна
		{"sfs", false, 3}, // первая не прошла, дальше одна удачная — провал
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
			if !c.ok && !strings.HasPrefix(r.Error, "attempts ") {
				t.Errorf("ошибка %q: ждали счёт попыток «attempts N/M ok: …»", r.Error)
			}
		})
	}
}

// Дата-центр Telegram на тестовом сервере:
//
//	/api    — resPQ с nonce из запроса (как настоящий DC)
//	/wrong  — resPQ с чужим nonce
//	/404    — 404 (так DC отвечает на GET)
//	/slow   — resPQ через 300 мс
func telegramDC(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != "POST" || len(body) != 40 || binary.LittleEndian.Uint32(body[20:]) != 0xbe7e8ef1 || r.URL.Fragment != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ans := make([]byte, 100)
		binary.LittleEndian.PutUint32(ans[16:], 80)
		binary.LittleEndian.PutUint32(ans[20:], 0x05162463)
		copy(ans[24:40], body[24:40])
		switch r.URL.Path {
		case "/api":
		case "/wrong":
			ans[24] ^= 0xff
		case "/404":
			w.WriteHeader(http.StatusNotFound)
			return
		case "/slow":
			time.Sleep(300 * time.Millisecond)
		}
		w.Write(ans)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// Ловит: успех без ответа сервера Telegram (любой 200, чужой nonce, 404), проверку без
// тайм-аута, метку после # в запросе (дашборд её ждёт в отчёте, серверу она не нужна).
func TestCheckByTelegramDC(t *testing.T) {
	dc := telegramDC(t)
	client := &http.Client{Transport: &http.Transport{}}
	cases := []struct {
		name, path  string
		ok          bool
		errContains string
	}{
		{"resPQ с нашим nonce — прошёл, метка в отчёте", "/api#telegram-dc2", true, ""},
		{"чужой nonce — не прошёл", "/wrong", false, "no resPQ"},
		{"404 — не прошёл", "/404", false, "HTTP status: 404"},
		{"ответ позже тайм-аута — не прошёл", "/slow", false, "Client.Timeout"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := checkByTelegramDC(client, dc+c.path, 100*time.Millisecond)
			if r.Success != c.ok || r.URL != dc+c.path {
				t.Fatalf("%+v", r)
			}
			if c.errContains == "" && r.Error != "" || !strings.Contains(r.Error, c.errContains) {
				t.Fatalf("ошибка %q, ждали %q", r.Error, c.errContains)
			}
		})
	}
}

// Ловит: проверка Telegram не идёт через прокси или не влияет на online.
func TestTelegramDCDecidesOnline(t *testing.T) {
	for _, c := range []struct {
		path   string
		online bool
	}{{"/api#telegram-dc2", true}, {"/wrong", false}} {
		site := testSite(t).URL
		dc := telegramDC(t)
		port, conns := testSocks5(t)
		p := &models.ProxyConfig{Protocol: "socks", Server: "10.0.0.1", Port: 1080, Name: "host", StableID: "id", Index: 0}
		pc := NewProxyChecker([]*models.ProxyConfig{p}, port, site+"/ip", 5, "", []string{site + "/bytes/100"}, 5, 50, nil, 0, "download", 0)
		pc.SetPing(nil, 100*time.Millisecond)
		pc.SetTelegramDC(dc + c.path)
		pc.CheckAllProxies()
		online, _, _, _ := pc.GetProxyResultByStableID("id")
		checks := pc.GetDownloadChecksByStableID("id")
		if online != c.online || len(checks) != 2 || checks[1].Via != "xray" || checks[1].URL != dc+c.path {
			t.Fatalf("%s: online=%v checks=%+v, ждали online=%v и вторую проверку — Telegram через xray", c.path, online, checks, c.online)
		}
		if conns.Load() < 3 {
			t.Fatalf("%s: через SOCKS %d соединений, ждали сайт + не меньше 2 попыток Telegram", c.path, conns.Load())
		}
	}
}
