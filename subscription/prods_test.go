package subscription

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"xray-checker/config"
	"xray-checker/models"
	"xray-checker/xray"
)

// Ловит: старая запись без прода сломалась; «=» внутри самой ссылки принят за имя прода; после запятой
// пробел — и второй прод молча не проверяется.
func TestSplitProd(t *testing.T) {
	for in, want := range map[string][2]string{
		"other=https://sub.test/sub/abc/v2ray-json": {"other", "https://sub.test/sub/abc/v2ray-json"},
		"https://sub.test/sub/abc":                  {"", "https://sub.test/sub/abc"},
		"https://sub.test/?a=https://x.test":        {"", "https://sub.test/?a=https://x.test"},
		"file:///sub.json":                          {"", "file:///sub.json"},
		" other=https://sub.test/sub/abc ":          {"other", "https://sub.test/sub/abc"},
	} {
		if prod, link := SplitProd(in); prod != want[0] || link != want[1] {
			t.Errorf("%s: прод %q, ссылка %q", in, prod, link)
		}
	}
}

// Ловит: хост с чужим продом; подписка одного прода не отдалась — и пропали хосты обоих или его самого.
func TestTwoProdsAndBrokenSubscription(t *testing.T) {
	old := config.CLIConfig
	t.Cleanup(func() { config.CLIConfig = old })
	config.CLIConfig.Subscription.JSONFormat = false
	var broken atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" && broken.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		fmt.Fprintf(w, "vless://11111111-1111-1111-1111-111111111111@192.0.2.1:443?type=tcp&security=none#host-%s", r.URL.Path[1:])
	}))
	defer srv.Close()
	urls := []string{"npvpn=" + srv.URL + "/npvpn", "other=" + srv.URL + "/other"}

	for _, down := range []bool{false, true} {
		broken.Store(down)
		configs, err := ReadFromMultipleSources(urls)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, c := range configs {
			got = append(got, c.Prod+" "+c.Name+" "+c.SubURL)
		}
		want := []string{"npvpn host-npvpn " + srv.URL + "/npvpn", "other host-other " + srv.URL + "/other"}
		if !slices.Equal(got, want) {
			t.Errorf("подписка other лежит=%t: %q, ждали %q", down, got, want)
		}
	}
}

// Ловит: подписка не отдалась, и у хостов, которые checker сейчас проверяет, сменился номер — а по нему
// выбирается порт xray: хост проверялся бы через чужой, мёртвый показался бы живым.
func TestBrokenSubscriptionKeepsLiveIndexes(t *testing.T) {
	old := config.CLIConfig
	t.Cleanup(func() { config.CLIConfig = old })
	config.CLIConfig.Subscription.JSONFormat = false
	var has, broken atomic.Bool
	fakeNet(t, &has, map[string][]string{"many.test": {"192.0.2.1", "192.0.2.2", "192.0.2.3"}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/other" && broken.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		server := map[string]string{"/npvpn": "many.test", "/other": "192.0.2.9"}[r.URL.Path]
		fmt.Fprintf(w, "vless://11111111-1111-1111-1111-111111111111@%s:443?type=tcp&security=none#h", server)
	}))
	defer srv.Close()
	read := func() []*models.ProxyConfig {
		configs, err := ReadFromMultipleSources([]string{"npvpn=" + srv.URL + "/npvpn", "other=" + srv.URL + "/other"})
		if err != nil {
			t.Fatal(err)
		}
		if configs, err = ResolveDomainsForConfigs(configs); err != nil {
			t.Fatal(err)
		}
		return configs
	}
	live := read()
	xray.PrepareProxyConfigs(live)
	broken.Store(true)
	if again := read(); !xray.IsConfigsEqual(live, again) {
		t.Fatalf("список сменился: было %d, стало %d", len(live), len(again))
	}
	for i, c := range live {
		if c.Index != i {
			t.Errorf("%s %s: номер %d, ждали %d", c.Prod, c.Server, c.Index, i)
		}
	}
}

// Ловит: подписка не скачалась — и её ссылка с ключом целиком в логе.
func TestFetchErrorHidesLink(t *testing.T) {
	for _, link := range []string{"http://127.0.0.1:1/sub/SECRET/v2ray-json", "http://127.0.0.1:1/sub/SECRET\x7f"} {
		for _, urls := range [][]string{{link}, {link, link + "2"}} {
			if _, err := ReadFromMultipleSources(urls); err == nil || strings.Contains(err.Error(), "SECRET") {
				t.Errorf("подписок %d: %v", len(urls), err)
			}
		}
	}
}

// Ловит: домен раскрыт в IP, а прод и подписка у копий потерялись — хосты other ушли бы в отчёт npvpn.
// И второй проход с тем же списком (подписка лежит): имя не должно обрастать «#1 #1».
func TestResolveKeepsProd(t *testing.T) {
	var has atomic.Bool
	fakeNet(t, &has, map[string][]string{"many.test": {"192.0.2.1", "192.0.2.2"}})
	src := []*models.ProxyConfig{{Protocol: "vless", Server: "many.test", Port: 443, Name: "h", Prod: "other", SubURL: "u"}}
	for range 2 {
		out, err := ResolveDomainsForConfigs(src)
		if err != nil || len(out) != 2 {
			t.Fatal(len(out), err)
		}
		for i, c := range out {
			if want := fmt.Sprintf("h #%d", i+1); c.Prod != "other" || c.SubURL != "u" || c.Name != want {
				t.Errorf("%s: прод %q, подписка %q, ждали имя %s", c.Name, c.Prod, c.SubURL, want)
			}
		}
	}
}

// Ловит: строка-заголовок со стрелками из подписки проверяется как хост — вечный «Недоступен», алерт и мёртвый
// конфиг в Lifetime; вместе с ней выкинут настоящий LTE-хост. Обе дороги: обычная и чужая подписка (клиент Happ).
func TestStubHostsAreSkipped(t *testing.T) {
	old := config.CLIConfig
	t.Cleanup(func() { config.CLIConfig = old })
	config.CLIConfig.Subscription.JSONFormat = false
	const link = "vless://11111111-1111-1111-1111-111111111111@%s:443?type=tcp&security=none#%s\n"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, link+link+link, "192.0.2.1", "host", "null", url.PathEscape("⬇️ Дополнительно [LTE] ⬇️"), "192.0.2.2", url.PathEscape("🇪🇺 [LTE] #1"))
	}))
	defer srv.Close()
	for way, read := range map[string]func() ([]*models.ProxyConfig, string, error){
		"обычная": func() ([]*models.ProxyConfig, string, error) { return ReadFromSource(srv.URL) },
		"чужая":   func() ([]*models.ProxyConfig, string, error) { return ReadFromSourceAsClient(srv.URL, "Happ/1.0") },
	} {
		configs, _, err := read()
		var names []string
		for _, c := range configs {
			names = append(names, c.Name)
		}
		if err != nil || !slices.Equal(names, []string{"host", "🇪🇺 [LTE] #1"}) {
			t.Errorf("%s: хосты %q, ошибка %v", way, names, err)
		}
	}
}
