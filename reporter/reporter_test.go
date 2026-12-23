package reporter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"

	"xray-checker/checker"
	"xray-checker/config"
	"xray-checker/models"
	"xray-checker/subscription"
)

func keys(m map[string]any) string {
	var k []string
	for key := range m {
		k = append(k, key)
	}
	sort.Strings(k)
	return strings.Join(k, ",")
}

// Ловит: поломку контракта с ingest (xray-ingest/app/schemas.py в ext-grafana). Переименовали
// поле или убрали checks → ingest отвечает 422 или молча теряет проверки, дашборд пустеет.
// Один хост: через xray — отказ (на порту никого), напрямую — успех.
func TestPayloadMatchesIngestContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			w.Write([]byte("1.2.3.4"))
			return
		}
		w.Write(make([]byte, 100))
	}))
	defer srv.Close()

	old := config.CLIConfig
	t.Cleanup(func() { config.CLIConfig = old })
	config.CLIConfig.Report.Slug = " ekb-test "
	config.CLIConfig.Report.Region = "RU"
	config.CLIConfig.Report.City = "Екатеринбург"
	config.CLIConfig.Proxy.CheckMethod = "download"

	p := &models.ProxyConfig{Protocol: "vless", Server: "10.0.0.1", Port: 443, Name: "Германия #2", StableID: "id1",
		ConfigHash: strings.Repeat("c", 64)}
	pc := checker.NewProxyChecker([]*models.ProxyConfig{p}, 1, srv.URL+"/ip", 5, "",
		[]string{srv.URL + "/x"}, 5, 50, []string{srv.URL + "/d"}, 50, "download", 0)
	pc.CheckAllProxies()

	payload, err := buildPayload(pc, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(payload)
	var got map[string]any
	json.Unmarshal(raw, &got)

	if k := keys(got); k != "check_method,checked_at,checker_version,probe,proxies,public_ip,subscription_name,summary" &&
		k != "check_method,checked_at,checker_version,probe,proxies,public_ip,summary" {
		t.Errorf("верхний уровень: %s", k)
	}
	if got["public_ip"] != "1.2.3.4" || got["check_method"] != "download" {
		t.Errorf("public_ip=%v check_method=%v", got["public_ip"], got["check_method"])
	}

	probe := got["probe"].(map[string]any)
	if k := keys(probe); k != "city,name,region,slug" {
		t.Errorf("probe: %s (operator больше не шлём, name обязателен)", k)
	}
	if probe["slug"] != "ekb-test" || probe["name"] != "ekb-test" {
		t.Errorf("probe slug=%v name=%v: ждали ekb-test в обоих (name = slug)", probe["slug"], probe["name"])
	}

	// Новая точка задаёт только PROBE_SLUG: region и city не шлём вовсе, а не пустыми —
	// пустую строку старый ingest отклонил бы (422), а дашборд берёт регион по IP.
	config.CLIConfig.Report.Region = ""
	config.CLIConfig.Report.City = ""
	bare, err := buildPayload(pc, "test", "")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ = json.Marshal(bare)
	var gotBare map[string]any
	json.Unmarshal(raw, &gotBare)
	if k := keys(gotBare["probe"].(map[string]any)); k != "name,slug" {
		t.Errorf("probe без PROBE_REGION/PROBE_CITY: %s, ждали name,slug", k)
	}

	proxies := got["proxies"].([]any)
	if len(proxies) != 1 {
		t.Fatalf("proxies: %d", len(proxies))
	}
	px := proxies[0].(map[string]any)
	if k := keys(px); k != "address,checks,config_hash,exit_ip,name,online,protocol,stable_id" {
		t.Errorf("proxy: %s", k)
	}
	// Ловит: хеш не дошёл до отчёта — ingest не узнает, какой конфиг проверяли.
	if px["config_hash"] != strings.Repeat("c", 64) {
		t.Errorf("config_hash=%v", px["config_hash"])
	}
	// Хост мёртв — IP выхода не узнали: exit_ip пустой, но есть (дашборд и алерт покажут «→ ?»).
	// Ловит: пустой IP не шлётся — не отличить от старого checker'а, который IP не спрашивает
	if px["exit_ip"] != "" {
		t.Errorf("exit_ip=%v, ждали пустую строку", px["exit_ip"])
	}
	if px["online"] != false || px["address"] != "10.0.0.1:443" {
		t.Errorf("proxy online=%v address=%v", px["online"], px["address"])
	}

	checks := px["checks"].([]any)
	if len(checks) != 2 {
		t.Fatalf("checks: %d, ждали 2 (xray + direct)", len(checks))
	}
	xray, direct := checks[0].(map[string]any), checks[1].(map[string]any)
	if k := keys(xray); k != "bytes,error,success,total_ms,ttfb_ms,url,via" {
		t.Errorf("check xray: %s", k)
	}
	if k := keys(direct); k != "bytes,success,total_ms,ttfb_ms,url,via" {
		t.Errorf("check direct: %s (error без ошибки не шлём)", k)
	}
	if xray["via"] != "xray" || xray["success"] != false || xray["url"] != srv.URL+"/x" {
		t.Errorf("check xray: %v", xray)
	}
	if direct["via"] != "direct" || direct["success"] != true || direct["bytes"].(float64) < 50 {
		t.Errorf("check direct: %v", direct)
	}
}

// Ловит: точка узнала про IPv6, а в отчёте этого нет — в таблице точек колонка «IPv6» пустая;
// не узнавала — шлёт «нет» вместо пусто.
func TestPayloadIPv6(t *testing.T) {
	old := config.CLIConfig
	t.Cleanup(func() { config.CLIConfig = old })
	config.CLIConfig.Report.Slug = "p"
	ip := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("1.2.3.4")) }))
	defer ip.Close()
	pc := checker.NewProxyChecker(nil, 1, ip.URL, 5, "", nil, 5, 50, nil, 50, "download", 0)

	sent := func() any {
		payload, err := buildPayload(pc, "test", "")
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(payload)
		var got map[string]any
		json.Unmarshal(raw, &got)
		return got["ipv6"]
	}
	if v := sent(); v != nil {
		t.Errorf("IPv6 не узнавали, а в отчёте %v", v)
	}
	if _, err := subscription.ResolveDomainsForConfigs(nil); err != nil { // узнаёт IPv6 этой машины
		t.Fatal(err)
	}
	if v, ok := sent().(bool); !ok || v != *subscription.HasIPv6() {
		t.Errorf("ipv6 в отчёте %v, ждали %v", v, *subscription.HasIPv6())
	}
}
