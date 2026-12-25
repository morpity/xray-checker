package reporter

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"xray-checker/checker"
	"xray-checker/config"
)

// Ловит: свой конфиг «жив» по общему online или по прямой проверке, а не по YouTube через хост —
// тогда у своих и чужих разное правило «жив», и топ хостеров сравнивает разное.
func TestOwnAlive(t *testing.T) {
	yes := func() bool { return true }
	no := func() bool { return false }
	cases := []struct {
		name     string
		checks   []checker.DownloadCheck
		fallback func() bool
		want     bool
	}{
		{"YouTube через хост не пришёл, остальное ок", []checker.DownloadCheck{
			{URL: "https://speed.cloudflare.com/__down?bytes=100000", Via: "xray", Success: true},
			{URL: "https://www.youtube.com/", Via: "xray", Success: false},
		}, yes, false},
		{"YouTube через хост пришёл", []checker.DownloadCheck{
			{URL: "https://www.youtube.com/", Via: "xray", Success: true},
		}, no, true},
		{"YouTube напрямую не в счёт", []checker.DownloadCheck{
			{URL: "https://www.youtube.com/", Via: "direct", Success: true},
		}, no, false},
		{"проверки YouTube нет (LTE лёгкий проход) — общий online", nil, yes, true},
	}
	for _, c := range cases {
		if got := OwnAlive(false, c.checks, c.fallback); got != c.want {
			t.Errorf("%s: %v, ждали %v", c.name, got, c.want)
		}
	}
}

// Ловит: конфиг хоста РФ «умер», потому что через него закрыт YouTube или упали сами Госуслуги; не умер, хотя не
// открывается ничего; у обычного хоста Т-Банк стал заменой YouTube.
func TestOwnAliveRU(t *testing.T) {
	for _, c := range []struct {
		name                        string
		ru, youtube, tbank, gos, ok bool
	}{
		{"YouTube закрыт", true, false, true, true, true},
		{"Госуслуги упали", true, true, true, false, true},
		{"открылись только Госуслуги", true, false, false, true, false},
		{"не РФ, YouTube закрыт", false, false, true, true, false},
	} {
		checks := []checker.DownloadCheck{
			{URL: "https://www.youtube.com/", Via: "xray", Success: c.youtube},
			{URL: "https://www.gosuslugi.ru/", Via: "xray", Success: c.gos},
			{URL: "https://www.tbank.ru/", Via: "xray", Success: c.tbank},
		}
		if got := OwnAlive(c.ru, checks, func() bool { return !c.ok }); got != c.ok {
			t.Errorf("%s: %v, ждали %v", c.name, got, c.ok)
		}
	}
}

// Ловит: пропущенные подписки не доходят до ingest (поле не в JSON или под другим именем) —
// ingest не знает, что конфиги не проверяли, и считает их пропуском.
func TestLifetimeReportCarriesSkippedSubscriptions(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{"success":true,"run_id":1,"lives":0}`))
	}))
	defer srv.Close()
	old := config.CLIConfig
	defer func() { config.CLIConfig = old }()
	config.CLIConfig = config.CLI{}
	config.CLIConfig.Report.Slug, config.CLIConfig.Report.Token = "p1", "t"

	if err := SendLifetimeReport(nil, nil, []string{"sub.example"}, "test", srv.URL+"/xray-lifetime/report"); err != nil {
		t.Fatal(err)
	}
	if s, _ := json.Marshal(got["skipped_subscriptions"]); string(s) != `["sub.example"]` {
		t.Fatalf("skipped_subscriptions = %s", s)
	}
}
