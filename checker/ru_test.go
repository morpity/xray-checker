package checker

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"xray-checker/models"
)

// Ловит: русский хост не узнан (с флагом, но без слова «Россия») — остался на Telegram и YouTube; чужой принят
// за русский: «ru» в имени сервера, часть слова, вход в РФ при выходе в другой стране.
func TestIsRU(t *testing.T) {
	for name, want := range map[string]bool{
		"Россия 🇷🇺 #1": true, "🇷🇺🚀 [Город] #1": true, "🇷🇺🐢 [Город] [🇯🇵 GEO]": true, "[РФ] x": true, "Russia-1": true, "rf": true,
		"test ru-1 🇩🇪": false, "🇯🇵 [Город->Япония]": false, "Surf": false, "Белоруссия": false, "": false,
	} {
		if IsRU(name) != want {
			t.Errorf("%q: %t, ждали %t", name, !want, want)
		}
	}
}

// Ловит: через хост РФ всё ещё проверяется Telegram; YouTube роняет хост или пропал из отчёта; упавшие Госуслуги
// или Т-Банк хост не роняют; короткая страница Госуслуг (9 КБ) принята за провал, а Т-Банк — за успех;
// у остальных хостов появились Госуслуги или YouTube перестал их ронять.
func TestRUHostChecks(t *testing.T) {
	size := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(make([]byte, size[r.URL.Path])) }))
	defer srv.Close()
	port, _ := testSocks5(t)
	for _, tc := range []struct {
		what, name, broken string
		online             bool
	}{
		{"всё работает", "🇷🇺 x", "", true},
		{"YouTube закрыт", "🇷🇺 x", "/youtube", true},
		{"Госуслуги закрыты", "🇷🇺 x", "/gosuslugi", false},
		{"Т-Банк отдал 9 КБ", "🇷🇺 x", "/tbank", false},
		{"не РФ, всё работает", "x", "", true},
		{"не РФ, YouTube закрыт", "x", "/youtube", false},
		{"не РФ, Госуслуги не при чём", "x", "/gosuslugi", true},
	} {
		size = map[string]int{"/youtube": 20000, "/gosuslugi": 9376, "/tbank": 20000, "/ip": 0}
		if tc.broken == "/tbank" {
			size["/tbank"] = 9376
		} else {
			size[tc.broken] = 0
		}
		p := &models.ProxyConfig{Protocol: "socks", Server: "10.0.0.1", Port: 1080, Name: tc.name, StableID: "x"}
		pc := NewProxyChecker([]*models.ProxyConfig{p}, port, srv.URL+"/ip", 5, "", []string{srv.URL + "/youtube"}, 5, 17000, nil, 0, "download", 0)
		pc.SetPing(nil, time.Second)
		pc.SetTelegramDC(telegramDC(t) + "/api#telegram")
		pc.SetRU([]string{srv.URL + "/gosuslugi", srv.URL + "/tbank"})
		pc.CheckAllProxies()
		online, _, _, _ := pc.GetProxyResultByStableID("x")
		got := ""
		for _, c := range pc.GetDownloadChecksByStableID("x") {
			got += c.URL[strings.LastIndexAny(c.URL, "/#")+1:] + " "
		}
		want := "youtube telegram "
		if IsRU(tc.name) {
			want = "youtube gosuslugi tbank "
		}
		if online != tc.online || got != want {
			t.Errorf("%s: online=%t, проверки %q; ждали %t и %q", tc.what, online, got, tc.online, want)
		}
	}
}

// Ловит: русское и нерусское имя одного сервера получили общий результат — у одного из них чужие проверки.
func TestSameHostRUApart(t *testing.T) {
	first, _ := groupSame([]*models.ProxyConfig{{Server: "a", Name: "x"}, {Server: "a", Name: "🇷🇺 x"}, {Server: "a", Name: "🇷🇺 y"}}, "[LTE]")
	if len(first) != 2 {
		t.Errorf("проверяется %d, ждали 2: x и один из русских", len(first))
	}
}

// Ловит: сертификат Минцифры не читается из образа; ему доверяют не только для Т-Банка — им можно было бы
// подделать любой сайт; для Т-Банка пропало окно HTTP/2 — страница приходит кусками в 100+ КБ.
func TestRussianCAOnlyForTBank(t *testing.T) {
	client := &http.Client{Transport: hostTransport(nil)}
	for site, want := range map[string]bool{
		"https://www.tbank.ru/": true, "https://tbank.ru/": true,
		"https://www.gosuslugi.ru/": false, "https://nottbank.ru/": false, "https://x.example/tbank.ru": false,
	} {
		tr := siteClient(client, site).Transport.(*http.Transport)
		if got := tr.TLSClientConfig != nil && tr.TLSClientConfig.RootCAs != nil; got != want {
			t.Errorf("%s: сертификат Минцифры %t, ждали %t", site, got, want)
		}
		if want && (!tr.ForceAttemptHTTP2 || tr.HTTP2 == nil || tr.HTTP2.MaxReceiveBufferPerStream != siteWindow) {
			t.Errorf("%s: нет HTTP/2 с окном", site)
		}
	}
	roots := siteClient(client, "https://tbank.ru/").Transport.(*http.Transport).TLSClientConfig.RootCAs
	found := false
	for _, s := range roots.Subjects() { //nolint:staticcheck // нужен только добавленный сертификат
		found = found || strings.Contains(string(s), "Russian Trusted Root CA")
	}
	if !found {
		t.Error("сертификата Минцифры нет в хранилище")
	}
}
