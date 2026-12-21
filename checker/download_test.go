package checker

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"xray-checker/models"
)

// Тестовый сайт:
//
//	/ip        — «публичный IP» пробы
//	/bytes/N   — ровно N байт
//	/status/N  — HTTP-код N, без тела
//	/cut/N     — обещает 100 байт, отдаёт N и рвёт соединение
func testSite(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		n := 0
		if len(parts) == 2 {
			n, _ = strconv.Atoi(parts[1])
		}
		switch parts[0] {
		case "ip":
			io.WriteString(w, "1.2.3.4")
		case "bytes":
			w.Write(make([]byte, n))
		case "status":
			w.WriteHeader(n)
		case "cut":
			conn, buf, _ := w.(http.Hijacker).Hijack()
			fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n%s", make([]byte, n))
			buf.Flush()
			conn.Close()
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Минимальный SOCKS5 без пароля, только CONNECT — вместо xray. Через него идут проверки «via xray».
// Возвращает порт и счётчик соединений: по нему видно, что проверки правда шли через прокси.
func testSocks5(t *testing.T) (int, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var conns atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go socks5Serve(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, &conns
}

func socks5Serve(c net.Conn) {
	defer c.Close()
	hdr := make([]byte, 2) // версия, число методов
	if _, err := io.ReadFull(c, hdr); err != nil {
		return
	}
	io.ReadFull(c, make([]byte, hdr[1]))
	c.Write([]byte{5, 0}) // «без пароля»

	req := make([]byte, 4) // версия, команда, 0, тип адреса
	if _, err := io.ReadFull(c, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 1:
		ip := make([]byte, 4)
		io.ReadFull(c, ip)
		host = net.IP(ip).String()
	case 3:
		l := make([]byte, 1)
		io.ReadFull(c, l)
		name := make([]byte, l[0])
		io.ReadFull(c, name)
		host = string(name)
	default:
		return
	}
	p := make([]byte, 2)
	io.ReadFull(c, p)
	up, err := net.Dial("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p)))))
	if err != nil {
		c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	go io.Copy(up, c)
	io.Copy(c, up)
}

// Один хост, проверка download через тестовый SOCKS5; один проход CheckAllProxies.
func runDownload(t *testing.T, site string, xrayPaths []string, xrayMin int64, directPaths []string, directMin int64) (bool, []DownloadCheck, int64) {
	t.Helper()
	port, conns := testSocks5(t)
	p := &models.ProxyConfig{Protocol: "socks", Server: "10.0.0.1", Port: 1080, Name: "host", StableID: "id", Index: 0}
	var xray, direct []string
	for _, s := range xrayPaths {
		xray = append(xray, site+s)
	}
	for _, s := range directPaths {
		direct = append(direct, site+s)
	}
	pc := NewProxyChecker([]*models.ProxyConfig{p}, port, site+"/ip", 5, "", xray, 5, xrayMin, direct, directMin, "download", 0)
	pc.CheckAllProxies()

	online, latency, _, found := pc.GetProxyResultByStableID("id")
	if !found {
		t.Fatal("результата нет")
	}
	checks := pc.GetDownloadChecksByStableID("id")
	if len(checks) > 0 && latency != checks[0].TTFB {
		t.Errorf("задержка %v, ждали TTFB первого адреса %v", latency, checks[0].TTFB)
	}
	return online, checks, conns.Load()
}

// Ловит: смену правила online («хватит одного адреса») и влияние прямых проверок на online.
// Правило: online — только если через xray скачались ВСЕ адреса; прямые проверки — про интернет пробы, не про хост.
func TestOnlineOnlyWhenAllXrayURLsDownload(t *testing.T) {
	site := testSite(t).URL

	t.Run("все через xray скачались, прямая упала → online", func(t *testing.T) {
		online, checks, conns := runDownload(t, site, []string{"/bytes/100", "/bytes/100"}, 50, []string{"/status/403"}, 50)
		if !online {
			t.Fatalf("ждали online, checks=%+v", checks)
		}
		if conns != 3 {
			t.Errorf("через SOCKS прошло %d соединений, ждали 3 (по одному на адрес через xray и IP выхода)", conns)
		}
		if len(checks) != 3 || checks[0].Via != "xray" || checks[1].Via != "xray" || checks[2].Via != "direct" || checks[2].Success {
			t.Fatalf("checks=%+v: ждали xray ok, xray ok, direct fail", checks)
		}
	})

	t.Run("один из двух через xray не скачался, прямая прошла → offline", func(t *testing.T) {
		online, checks, _ := runDownload(t, site, []string{"/bytes/100", "/bytes/10"}, 50, []string{"/bytes/100"}, 50)
		if online {
			t.Fatalf("ждали offline, checks=%+v", checks)
		}
		if len(checks) != 3 || !checks[0].Success || checks[1].Success || !checks[2].Success {
			t.Fatalf("checks=%+v: ждали xray ok, xray fail, direct ok", checks)
		}
	})
}

// Ловит: перепутанные пороги — через xray должен действовать свой minSize, напрямую — свой censorMinSize.
// Оба адреса отдают 60 байт: через xray порог 50 (успех), напрямую — 100 (провал).
func TestXrayAndDirectUseOwnMinSize(t *testing.T) {
	site := testSite(t).URL
	_, checks, _ := runDownload(t, site, []string{"/bytes/60"}, 50, []string{"/bytes/60"}, 100)
	if len(checks) != 2 || !checks[0].Success || checks[1].Success {
		t.Fatalf("checks=%+v: ждали xray ok (60 ≥ 50), direct fail (60 < 100)", checks)
	}
}

// Ловит: неверную границу порога, успех при HTTP-ошибке, потерю числа байт при обрыве.
func TestCheckByDownloadResult(t *testing.T) {
	site := testSite(t).URL
	pc := NewProxyChecker(nil, 1, "", 5, "", nil, 5, 0, nil, 0, "download", 0)
	client := &http.Client{Transport: &http.Transport{}}

	cases := []struct {
		name, path  string
		ok          bool
		bytes       int64
		errContains string
	}{
		{"ровно порог — успех", "/bytes/50", true, 50, ""},
		{"на байт меньше — провал без ошибки", "/bytes/49", false, 49, ""},
		{"403 — провал", "/status/403", false, 0, "HTTP status: 403"},
		{"обрыв на 30 байтах — байты сохранены", "/cut/30", false, 30, "download error after 30 bytes"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := pc.checkByDownload(client, site+c.path, 50)
			if r.Success != c.ok || r.Bytes != c.bytes || r.URL != site+c.path {
				t.Fatalf("%+v", r)
			}
			if c.errContains == "" && r.Error != "" || !strings.Contains(r.Error, c.errContains) {
				t.Fatalf("ошибка %q, ждали %q", r.Error, c.errContains)
			}
			if r.Total <= 0 {
				t.Fatalf("Total не заполнен: %+v", r)
			}
		})
	}
}

// Ловит: IP выхода (у каскада — выходная нода) не узнаётся в методе download; не узнали — checker
// повторяет прошлый IP из своего кеша: тогда он затирает в ingest свежий, узнанный другой точкой
// (ревью ext-grafana#9). Последний известный хранит ingest, checker шлёт пусто.
func TestExitIPEmptyWhenNotLearned(t *testing.T) {
	site := testSite(t).URL
	port, _ := testSocks5(t)
	p := &models.ProxyConfig{Protocol: "socks", Server: "10.0.0.1", Port: 1080, Name: "host", StableID: "id", Index: 0}
	pc := NewProxyChecker([]*models.ProxyConfig{p}, port, site+"/ip", 5, "", []string{site + "/bytes/100"}, 5, 50, nil, 0, "download", 0)

	pc.CheckAllProxies()
	if got := pc.GetExitIPByStableID("id"); got != "1.2.3.4" {
		t.Fatalf("IP выхода %q, ждали 1.2.3.4 (ответ /ip через туннель)", got)
	}

	// Сервис IP не ответил адресом (пустое тело) — пусто, не прошлый
	pc.ipCheck = site + "/status/500"
	pc.CheckAllProxies()
	if got := pc.GetExitIPByStableID("id"); got != "" {
		t.Fatalf("IP выхода %q после неудачного запроса, ждали пустой", got)
	}
}
