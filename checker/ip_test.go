package checker

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"xray-checker/models"
)

// Сервис «мой IP»: отвечает по очереди заданными ответами, последний повторяет; "" — ответить 500.
func ipService(t *testing.T, answers ...string) *httptest.Server {
	t.Helper()
	var i atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := int(i.Add(1)) - 1
		if n >= len(answers) {
			n = len(answers) - 1
		}
		if answers[n] == "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Write([]byte(answers[n]))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Время последнего результата с точностью до наносекунд (публичный lastCheck — в секундах).
func lastCheckTime(t *testing.T, pc *ProxyChecker, p *models.ProxyConfig) time.Time {
	t.Helper()
	v, ok := pc.results.Load(proxyMetricKey(p))
	if !ok {
		t.Fatal("результата нет")
	}
	return v.(proxyResult).lastCheck
}

func currentIPField(pc *ProxyChecker) string {
	pc.mu.RLock()
	defer pc.mu.RUnlock()
	return pc.currentIP
}

// Ловит: IP узнаётся один раз за жизнь контейнера. Тогда после включения VPN на машине
// в отчёте остаётся старый IP — и на дашборде неверные AS и хостер точки.
// Заодно: пробелы и перевод строки из ответа сервиса не попадают в IP.
func TestCurrentIPRefreshedEveryRun(t *testing.T) {
	srv := ipService(t, " 1.1.1.1\n", "2.2.2.2")
	pc := NewProxyChecker(nil, 1, srv.URL, 5, "", nil, 5, 1, nil, 1, "download", 0)

	pc.CheckAllProxies()
	if ip, _ := pc.GetCurrentIP(); ip != "1.1.1.1" {
		t.Fatalf("проход 1: IP %q, ждали 1.1.1.1", ip)
	}
	pc.CheckAllProxies()
	if ip, _ := pc.GetCurrentIP(); ip != "2.2.2.2" {
		t.Fatalf("проход 2: IP %q, ждали 2.2.2.2", ip)
	}
}

// Ловит: сервис IP недоступен → (а) проход download отменяется целиком, хотя IP ему не нужен,
// или (б) в отчёт уходит IP прошлого прохода. Ждём: проверки идут, IP пустой.
func TestIPServiceDownDownloadStillChecksWithoutStaleIP(t *testing.T) {
	srv := ipService(t, "1.1.1.1", "")
	p := &models.ProxyConfig{Protocol: "socks", Server: "10.0.0.1", Port: 1080, Name: "host", StableID: "id"}
	// через xray — на порт, где никого нет: проверка падает сразу, но результат записывается
	pc := NewProxyChecker([]*models.ProxyConfig{p}, 1, srv.URL, 5, "", []string{srv.URL}, 5, 1, nil, 1, "download", 0)

	pc.CheckAllProxies()
	first := lastCheckTime(t, pc, p)

	pc.CheckAllProxies() // сервис IP теперь отвечает 500
	if ip := currentIPField(pc); ip != "" {
		t.Fatalf("после отказа сервиса IP %q, ждали пустой", ip)
	}
	if second := lastCheckTime(t, pc, p); !second.After(first) {
		t.Fatalf("проверки во втором проходе не шли: first=%v second=%v", first, second)
	}
	if _, err := pc.RefreshCurrentIP(); err == nil {
		t.Fatal("ответ 500 принят за IP")
	}
}

// Ловит: метод ip без своего IP проверяет хосты — сравнивать не с чем, все хосты были бы «недоступны».
func TestIPServiceDownIPMethodSkipsRun(t *testing.T) {
	srv := ipService(t, "")
	p := &models.ProxyConfig{Protocol: "socks", Server: "10.0.0.1", Port: 1080, Name: "host", StableID: "id"}
	pc := NewProxyChecker([]*models.ProxyConfig{p}, 1, srv.URL, 5, "", nil, 5, 1, nil, 1, "ip", 0)

	pc.CheckAllProxies()
	if _, _, _, found := pc.GetProxyResultByStableID("id"); found {
		t.Fatal("метод ip проверял хосты без своего IP")
	}
}

// Ловит: метод ip считает туннель рабочим, когда трафик идёт мимо него. Свой IP обрезается
// (RefreshCurrentIP), а IP через туннель — нет: "1.1.1.1" != "1.1.1.1\n" (ревью xray-checker#5).
// Здесь «туннель» — прямой клиент: выходит тот же IP, проверка обязана провалиться.
func TestIPMethodSameIPWithNewlineIsNotWorking(t *testing.T) {
	srv := ipService(t, "1.1.1.1\n")
	pc := NewProxyChecker(nil, 1, srv.URL, 5, "", nil, 5, 1, nil, 1, "ip", 0)
	if _, err := pc.RefreshCurrentIP(); err != nil {
		t.Fatal(err)
	}
	ok, msg, _, err := pc.checkByIP(&http.Client{Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatalf("тот же IP с переводом строки принят за рабочий туннель: %s", msg)
	}
}
