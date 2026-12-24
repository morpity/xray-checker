package xray

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Ловит: запустился второй xray (Lifetime) — и хосты с фрагментацией у первого рвутся сразу (EOF): так
// «упали» хосты второго прода; второй остановился или не создался вовсе — то же у оставшегося.
func TestFragmentHostsWorkWithTwoXrays(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) }))
	defer srv.Close()
	start := func(name string) (*Runner, func() error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		l.Close()
		file := filepath.Join(t.TempDir(), "x.json")
		os.WriteFile(file, []byte(fmt.Sprintf(`{"log":{"loglevel":"none"},
			"inbounds":[{"listen":"127.0.0.1","port":%d,"protocol":"socks"}],
			"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow"}]},"tag":"host","streamSettings":{"sockopt":{"dialerProxy":"%s"}}},
				{"protocol":"freedom","tag":"%s","settings":{"finalRules":[{"action":"allow"}],"fragment":{"packets":"tlshello","length":"1-1","interval":"0"}}}]}`,
			port, name, name)), 0o600)
		r := NewRunner(file)
		if err := r.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Stop() })
		proxy, _ := url.Parse(fmt.Sprintf("socks5://127.0.0.1:%d", port))
		return r, func() error {
			c := http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
			resp, err := c.Get(srv.URL)
			if err == nil {
				resp.Body.Close()
			}
			return err
		}
	}
	_, viaMain := start("main-fragment")
	if err := viaMain(); err != nil {
		t.Fatalf("один xray: %v", err)
	}
	life, viaLife := start("life-fragment")
	if e1, e2 := viaMain(), viaLife(); e1 != nil || e2 != nil {
		t.Errorf("два xray: основной %v, второй %v", e1, e2)
	}
	life.Stop()
	if err := viaMain(); err != nil {
		t.Errorf("второй остановлен: %v", err)
	}
	broken := filepath.Join(t.TempDir(), "x.json") // две одинаковые метки: конфиг читается, xray не создаётся
	os.WriteFile(broken, []byte(`{"outbounds":[{"protocol":"freedom","tag":"x"},{"protocol":"freedom","tag":"x"}]}`), 0o600)
	if NewRunner(broken).Start() == nil {
		t.Fatal("xray с одинаковыми метками создался")
	}
	if err := viaMain(); err != nil {
		t.Errorf("второй не создался: %v", err)
	}
}
