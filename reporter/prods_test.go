package reporter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"xray-checker/checker"
	"xray-checker/config"
	"xray-checker/models"
)

// Ловит: хосты other в отчёте npvpn (или наоборот); отчёт одного прода не принят — и второй не ушёл;
// в Lifetime чужой прод или подписка.
func TestReportPerProd(t *testing.T) {
	type report struct {
		Summary struct{ Total int }
		Proxies []struct{ Name, Prod, Subscription string }
	}
	got := map[string]report{}
	refuse := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			w.Write([]byte("1.2.3.4"))
			return
		}
		if r.URL.Path == refuse {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var rep report
		json.NewDecoder(r.Body).Decode(&rep)
		key := r.URL.Path
		if key == "/xray-lifetime/report" {
			key += " " + rep.Proxies[0].Prod
		}
		got[key] = rep
	}))
	defer srv.Close()
	old := config.CLIConfig
	t.Cleanup(func() { config.CLIConfig = old })
	config.CLIConfig.Report.Slug, config.CLIConfig.Report.Token = "p", "t"
	config.CLIConfig.Report.URL = srv.URL + "/xray-probe/npvpn/report"

	host := func(name, prod string) *models.ProxyConfig {
		return &models.ProxyConfig{Protocol: "vless", Server: "192.0.2.1", Port: 443, Name: name, StableID: name,
			Prod: prod, SubURL: "https://" + prod + ".test/sub/key", ConfigHash: name}
	}
	send := func(proxies ...*models.ProxyConfig) (error, error) {
		clear(got)
		pc := checker.NewProxyChecker(proxies, 1, srv.URL+"/ip", 5, "", nil, 5, 50, nil, 50, "download", 0)
		return SendReports(pc, "test"), SendOwnLifetimeReport(pc, "test")
	}

	if e1, e2 := send(host("n1", "npvpn"), host("o1", "other"), host("o2", "other")); e1 != nil || e2 != nil {
		t.Fatal(e1, e2)
	}
	for prod, n := range map[string]int{"npvpn": 1, "other": 2} {
		for _, key := range []string{"/xray-probe/" + prod + "/report", "/xray-lifetime/report " + prod} {
			r := got[key]
			if len(r.Proxies) != n {
				t.Fatalf("%s: хостов %d, ждали %d", key, len(r.Proxies), n)
			}
			for _, p := range r.Proxies {
				if p.Name[0] != prod[0] {
					t.Errorf("%s: чужой хост %s", key, p.Name)
				}
			}
		}
		if p := got["/xray-lifetime/report "+prod].Proxies[0]; p.Subscription != prod+".test" {
			t.Errorf("Lifetime %s: подписка %q", prod, p.Subscription)
		}
	}
	if n := got["/xray-probe/other/report"].Summary.Total; n != 2 {
		t.Errorf("итог отчёта other: %d хостов, ждали 2", n)
	}

	refuse = "/xray-probe/npvpn/report"
	if err, _ := send(host("n1", "npvpn"), host("o1", "other")); err == nil || len(got["/xray-probe/other/report"].Proxies) != 1 {
		t.Errorf("npvpn не принят: ошибка %v, хостов в отчёте other %d", err, len(got["/xray-probe/other/report"].Proxies))
	}
	refuse = ""

	// одна подписка без имени, другая с именем того же прода — один отчёт: второй вытеснил бы хосты первого
	if e1, e2 := send(host("x", ""), host("n1", "npvpn")); e1 != nil || e2 != nil || len(got["/xray-probe/npvpn/report"].Proxies) != 2 ||
		len(got["/xray-lifetime/report npvpn"].Proxies) != 2 {
		t.Errorf("с именем и без: %v %v %v", e1, e2, got)
	}

	// без имени прода у подписки — как раньше: прод из REPORT_URL
	if e1, e2 := send(host("x", "")); e1 != nil || e2 != nil || len(got["/xray-probe/npvpn/report"].Proxies) != 1 ||
		len(got["/xray-lifetime/report npvpn"].Proxies) != 1 {
		t.Errorf("старая запись подписки: %v %v %v", e1, e2, got)
	}
}
