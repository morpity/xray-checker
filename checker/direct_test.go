package checker

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"xray-checker/models"
)

// За проход прямых проверок не больше directChecksPerRun, сколько бы ни было хостов;
// в следующем проходе — снова столько же.
func TestDirectChecksLimitedPerRun(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("1.2.3.4"))
	}))
	defer srv.Close()

	var proxies []*models.ProxyConfig
	for i := 0; i < 8; i++ {
		proxies = append(proxies, &models.ProxyConfig{
			Protocol: "socks", Server: fmt.Sprintf("10.0.0.%d", i), Port: 1080,
			Name: fmt.Sprintf("host %d", i), StableID: fmt.Sprintf("id%d", i), Index: i,
		})
	}
	// через xray — на порт, где никого нет: отказ сразу; напрямую — тестовый сервер
	pc := NewProxyChecker(proxies, 1, srv.URL, 2, "", []string{srv.URL}, 2, 1, []string{srv.URL}, 1, "download", 0)

	for run := 1; run <= 2; run++ {
		pc.CheckAllProxies()
		hosts := 0
		for _, p := range proxies {
			for _, c := range pc.GetDownloadChecksByStableID(p.StableID) {
				if c.Via == "direct" {
					if !c.Success {
						t.Fatalf("проход %d, %s: прямая проверка не прошла: %s", run, p.Name, c.Error)
					}
					hosts++
				}
			}
		}
		if hosts != directChecksPerRun {
			t.Fatalf("проход %d: прямых проверок %d, ждали %d", run, hosts, directChecksPerRun)
		}
	}
}
