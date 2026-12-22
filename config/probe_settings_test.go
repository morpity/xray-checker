package config

import (
	"reflect"
	"sort"
	"strings"
	"testing"
)

// Старый probe.env точки (как в env_test_probs.env и у xray-probe-prod): переопределяет проверки.
var oldProbeEnv = map[string]string{
	"SUBSCRIPTION_URL":         "https://example.invalid/sub/key/v2ray-json",
	"SUBSCRIPTION_JSON_FORMAT": "false",
	"PROXY_CHECK_INTERVAL":     "300",
	"PROXY_CHECK_METHOD":       "ip",
	"PROXY_DOWNLOAD_URL":       "https://www.youtube.com/",
	"PROXY_DOWNLOAD_MIN_SIZE":  "51200",
	"PROXY_DOWNLOAD_TIMEOUT":   "60",
	"PROXY_PING_URL":           "",
}

func withReport(env map[string]string) map[string]string {
	out := map[string]string{
		"REPORT_URL":   "https://ext.example.invalid:3001/xray-probe/npvpn/report",
		"REPORT_TOKEN": "t",
		"PROBE_SLUG":   "test-point",
	}
	for k, v := range env {
		out[k] = v
	}
	return out
}

// Ловит: точка NPVPN со старым probe.env проверяет не как остальные — env перебивает настройки образа,
// и дашборд сравнивает разное. С REPORT_URL настройки проверок и подписки — ровно значения по умолчанию.
func TestProbeSettingsFixedInReportMode(t *testing.T) {
	// эталон — чистая точка из 4 переменных; в подтесте, чтобы t.Setenv не протёк в разбор со старым env
	var clean CLI
	t.Run("clean", func(t *testing.T) {
		clean = parseEnv(t, withReport(map[string]string{"SUBSCRIPTION_URL": oldProbeEnv["SUBSCRIPTION_URL"]}))
	})
	cli := parseEnv(t, withReport(oldProbeEnv))
	ignored, err := FixProbeSettings(&cli)
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(cli.Proxy, clean.Proxy) {
		t.Errorf("Proxy после FixProbeSettings:\n%+v\nждали значения по умолчанию:\n%+v", cli.Proxy, clean.Proxy)
	}
	if cli.Subscription.JSONFormat != true {
		t.Errorf("SUBSCRIPTION_JSON_FORMAT=false подействовал, ждали true из образа")
	}
	// адрес подписки — свой у каждой точки, его не трогаем
	if want := []string{oldProbeEnv["SUBSCRIPTION_URL"]}; !reflect.DeepEqual(cli.Subscription.URLs, want) {
		t.Errorf("SUBSCRIPTION_URL → %q, ждали %q", cli.Subscription.URLs, want)
	}

	sort.Strings(ignored)
	want := []string{"PROXY_CHECK_INTERVAL", "PROXY_CHECK_METHOD", "PROXY_DOWNLOAD_MIN_SIZE", "PROXY_DOWNLOAD_TIMEOUT",
		"PROXY_DOWNLOAD_URL", "PROXY_PING_URL", "SUBSCRIPTION_JSON_FORMAT"}
	if !reflect.DeepEqual(ignored, want) {
		t.Errorf("проигнорированы %q, ждали %q (строка в лог должна назвать каждую)", ignored, want)
	}
}

// Ловит: проход Lifetime на точке идёт с другим интервалом или адресом проверки (LIFETIME_CHECK_INTERVAL,
// LIFETIME_CHECK_URL из старого env) или пишет чужие подписки не в тот прод — тогда «жизнь» на разных точках
// считается по-разному. Своё у точки (включён ли проход, её чужие подписки, HWID, порты) — из env, как было.
func TestLifetimeSettingsFixedInReportMode(t *testing.T) {
	var clean CLI
	t.Run("clean", func(t *testing.T) {
		clean = parseEnv(t, withReport(map[string]string{"SUBSCRIPTION_URL": oldProbeEnv["SUBSCRIPTION_URL"]}))
	})
	cli := parseEnv(t, withReport(map[string]string{
		"SUBSCRIPTION_URL":         oldProbeEnv["SUBSCRIPTION_URL"],
		"LIFETIME_ENABLED":         "true",
		"LIFETIME_CHECK_INTERVAL":  "60",
		"LIFETIME_CHECK_URL":       "https://example.invalid/204",
		"LIFETIME_XRAY_START_PORT": "30000",
		"FOREIGN_SUBSCRIPTION_URL": "https://a.example.invalid/sub,https://b.example.invalid/sub",
		"FOREIGN_PROD":             "other",
		"FOREIGN_HWID":             "a.example.invalid=hwid1",
	}))
	ignored, err := FixProbeSettings(&cli)
	if err != nil {
		t.Fatal(err)
	}
	if cli.Lifetime.CheckInterval != clean.Lifetime.CheckInterval || cli.Lifetime.CheckURL != clean.Lifetime.CheckURL ||
		cli.Foreign.Prod != clean.Foreign.Prod {
		t.Errorf("Lifetime %+v, Foreign.Prod %q; ждали как в образе: %+v, %q",
			cli.Lifetime, cli.Foreign.Prod, clean.Lifetime, clean.Foreign.Prod)
	}
	if !cli.Lifetime.Enabled || cli.Lifetime.StartPort != 30000 || len(cli.Foreign.URLs) != 2 ||
		!reflect.DeepEqual(cli.Foreign.HWID, []string{"a.example.invalid=hwid1"}) {
		t.Errorf("своё у точки потеряно: Lifetime %+v, Foreign %+v", cli.Lifetime, cli.Foreign)
	}
	sort.Strings(ignored)
	if want := []string{"FOREIGN_PROD", "LIFETIME_CHECK_INTERVAL", "LIFETIME_CHECK_URL"}; !reflect.DeepEqual(ignored, want) {
		t.Errorf("проигнорированы %q, ждали %q", ignored, want)
	}
}

// Ловит: фиксация задела обычный xray-checker (без REPORT_URL) — там env должен работать как в апстриме.
func TestProbeSettingsFromEnvWithoutReport(t *testing.T) {
	cli := parseEnv(t, oldProbeEnv)
	ignored, err := FixProbeSettings(&cli)
	if err != nil || ignored != nil {
		t.Fatalf("без REPORT_URL: ignored=%q err=%v, ждали ничего", ignored, err)
	}
	if cli.Proxy.DownloadMinSize != 51200 || cli.Proxy.CheckMethod != "ip" || len(cli.Proxy.PingUrl) != 0 {
		t.Errorf("без REPORT_URL env не подействовал: %+v", cli.Proxy)
	}
}

// Ловит: строка в логе «что читается из env» расходится с keepFromEnv — точка думает, что её LIFETIME_ENABLED
// игнорируется (или наоборот).
func TestKeptEnvMatchesKeepFromEnv(t *testing.T) {
	got := strings.Join(KeptEnv(), ",")
	want := "SUBSCRIPTION_URL,LIFETIME_ENABLED,LIFETIME_XRAY_START_PORT,FOREIGN_SUBSCRIPTION_URL,FOREIGN_HWID"
	if got != want {
		t.Fatalf("KeptEnv = %s, want %s", got, want)
	}
}
