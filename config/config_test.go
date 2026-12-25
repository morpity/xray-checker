package config

import (
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/alecthomas/kong"
)

// Разбор как в Parse, но без os.Args и выхода из программы.
func parseEnv(t *testing.T, env map[string]string) CLI {
	t.Helper()
	for k, v := range env {
		t.Setenv(k, v)
	}
	var cli CLI
	parser, err := kong.New(&cli, kong.Vars{"version": "test"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parser.Parse(nil); err != nil {
		t.Fatal(err)
	}
	return cli
}

// Ловит: список адресов из env читается одной строкой "a,b" — тогда скачивание идёт
// по несуществующему адресу и каждый хост «недоступен».
func TestDownloadURLsFromEnv(t *testing.T) {
	cli := parseEnv(t, map[string]string{
		"SUBSCRIPTION_URL":   "https://example.invalid/sub",
		"PROXY_DOWNLOAD_URL": "https://a.example/,https://b.example/",
	})
	if want := []string{"https://a.example/", "https://b.example/"}; !reflect.DeepEqual(cli.Proxy.DownloadUrlTarget, want) {
		t.Errorf("PROXY_DOWNLOAD_URL → %q, ждали %q", cli.Proxy.DownloadUrlTarget, want)
	}

	cli = parseEnv(t, map[string]string{
		"SUBSCRIPTION_URL":          "https://example.invalid/sub",
		"PROXY_DOWNLOAD_URL_CENSOR": "https://max.ru/,https://ya.ru/",
	})
	if len(cli.Proxy.DownloadUrlCensor) != 2 {
		t.Errorf("PROXY_DOWNLOAD_URL_CENSOR → %q, ждали 2 адреса", cli.Proxy.DownloadUrlCensor)
	}
}

// Ловит: пинг по умолчанию не тот (адрес, 8 с); пустой PROXY_PING_URL
// подменяется адресом по умолчанию — тогда пинг на точке не выключить.
func TestPingFromEnv(t *testing.T) {
	cli := parseEnv(t, map[string]string{"SUBSCRIPTION_URL": "https://example.invalid/sub"})
	// Пинг — только generate_204, как в INCY; Telegram — отдельной проверкой дата-центра (DC2)
	if want := []string{"https://www.gstatic.com/generate_204"}; !reflect.DeepEqual(cli.Proxy.PingUrl, want) || cli.Proxy.PingTimeout != 8 {
		t.Errorf("по умолчанию пинг %q, %d с; ждали %q, 8 с", cli.Proxy.PingUrl, cli.Proxy.PingTimeout, want)
	}
	if want := "http://149.154.167.51/api#telegram-dc2"; cli.Proxy.TelegramDcUrl != want {
		t.Errorf("по умолчанию Telegram %q, ждали %q (DC2; telegram в URL — по нему дашборд узнаёт колонку)", cli.Proxy.TelegramDcUrl, want)
	}
	// хосты РФ: по словам gosuslugi и tbank дашборд узнаёт колонки
	if want := []string{"https://www.gosuslugi.ru/", "https://www.tbank.ru/"}; !reflect.DeepEqual(cli.Proxy.RUUrl, want) {
		t.Errorf("по умолчанию сайты для хостов РФ %q, ждали %q", cli.Proxy.RUUrl, want)
	}

	cli = parseEnv(t, map[string]string{
		"SUBSCRIPTION_URL":   "https://example.invalid/sub",
		"PROXY_PING_URL":     "",
		"PROXY_PING_TIMEOUT": "7",
	})
	if strings.Join(cli.Proxy.PingUrl, "") != "" || cli.Proxy.PingTimeout != 7 {
		t.Errorf("PROXY_PING_URL=\"\", PROXY_PING_TIMEOUT=7 → %q, %d; ждали пусто (пинг выключен), 7", cli.Proxy.PingUrl, cli.Proxy.PingTimeout)
	}

	// Несколько адресов через запятую — каждый пингуется отдельно.
	cli = parseEnv(t, map[string]string{
		"SUBSCRIPTION_URL": "https://example.invalid/sub",
		"PROXY_PING_URL":   "https://www.gstatic.com/generate_204,https://example.invalid/ping",
	})
	if len(cli.Proxy.PingUrl) != 2 || cli.Proxy.PingUrl[1] != "https://example.invalid/ping" {
		t.Errorf("PROXY_PING_URL из двух адресов → %q, ждали 2 адреса", cli.Proxy.PingUrl)
	}
}

// Ловит: значения по умолчанию разошлись с рабочими настройками точек NPVPN. Новая точка
// задаёт только подписку, REPORT_URL/TOKEN и PROBE_SLUG — всё остальное должно работать
// как на действующих точках, иначе на дашборде она «Нет проверки напрямую» и её хосты не в счёт.
func TestDefaultsAreWorkingProbeSettings(t *testing.T) {
	cli := parseEnv(t, map[string]string{"SUBSCRIPTION_URL": "https://example.invalid/sub"})
	p := cli.Proxy
	cf, cfDirect, tg, yt := "https://speed.cloudflare.com/__down?bytes=17000", "https://speed.cloudflare.com/__down?bytes=20000", "https://telegram.org/dl/desktop/linux", "https://www.youtube.com/"
	if want := []string{cf, yt}; !reflect.DeepEqual(p.DownloadUrlTarget, want) {
		t.Errorf("через хост по умолчанию %q, ждали %q", p.DownloadUrlTarget, want)
	}
	if want := []string{"https://max.ru/", "https://ya.ru/", cfDirect, tg, yt}; !reflect.DeepEqual(p.DownloadUrlCensor, want) {
		t.Errorf("напрямую по умолчанию %q, ждали %q", p.DownloadUrlCensor, want)
	}
	if p.CheckMethod != "download" || p.CheckInterval != 120 || p.DownloadTimeout != 12 ||
		p.DownloadMinSize != 17000 || p.DownloadCensorMinSize != 18000 || !p.ResolveDomains || !cli.Subscription.JSONFormat {
		t.Errorf("по умолчанию: method=%s interval=%d timeout=%d min=%d censorMin=%d resolve=%v json=%v",
			p.CheckMethod, p.CheckInterval, p.DownloadTimeout, p.DownloadMinSize, p.DownloadCensorMinSize, p.ResolveDomains, cli.Subscription.JSONFormat)
	}
	// Ловит: файл Cloudflare меньше своего порога — упали бы все хосты или все точки; порог не больше 16 КБ —
	// замороженное на них соединение сошло бы за рабочее; LTE качает больше обычных
	for _, c := range []struct {
		urls []string
		min  int64
	}{{p.DownloadUrlTarget, p.DownloadMinSize}, {p.DownloadUrlCensor, p.DownloadCensorMinSize}} {
		for _, u := range c.urls {
			if _, size, ok := strings.Cut(u, "bytes="); ok {
				if n, _ := strconv.ParseInt(size, 10, 64); n < c.min || c.min <= 16<<10 {
					t.Errorf("%s: порог %d", u, c.min)
				}
			}
		}
	}
	if p.LTESiteMinSize > p.DownloadMinSize {
		t.Errorf("LTE качает %d, обычные %d", p.LTESiteMinSize, p.DownloadMinSize)
	}
	// Ловит: LTE (дорогой трафик) снова проверяется чаще, чем раз в 30 минут, или качает чаще раза в час
	if check, heavy := p.LTEEveryRuns*p.CheckInterval, p.LTEEveryRuns*p.LTEHeavyEvery*p.CheckInterval; p.LTEMatch != "[LTE]" || check != 30*60 || heavy != 60*60 {
		t.Errorf("LTE %q: проверка раз в %d с, скачивание раз в %d с, ждали 1800 и 3600", p.LTEMatch, check, heavy)
	}
}

// Ловит: возврат обязательного PROBE_REGION — без него новая точка не запустится,
// хотя регион и оператора дашборд берёт по публичному IP точки.
func TestReportWithoutRegion(t *testing.T) {
	cli := parseEnv(t, map[string]string{
		"SUBSCRIPTION_URL": "https://example.invalid/sub",
		"REPORT_URL":       "https://example.invalid/xray-probe/npvpn/report",
		"REPORT_TOKEN":     "t",
		"PROBE_SLUG":       "new-probe",
	})
	if err := cli.Validate(); err != nil {
		t.Errorf("без PROBE_REGION: %v", err)
	}
	cli.Report.Slug = ""
	if err := cli.Validate(); err == nil {
		t.Error("без PROBE_SLUG ждали ошибку: slug — ключ точки")
	}
}
