package reporter

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"xray-checker/config"
)

// probeNameSetup — чистая точка: свой файл имени и свои сервисы вместо настоящих.
func probeNameSetup(t *testing.T, slug string, answers ...string) (file string, asked *int) {
	t.Helper()
	oldFile, oldURLs, oldSlug, oldName := probeNameFile, probeGeoURLs, config.CLIConfig.Report.Slug, probeName
	t.Cleanup(func() {
		probeNameFile, probeGeoURLs, config.CLIConfig.Report.Slug, probeName = oldFile, oldURLs, oldSlug, oldName
	})
	asked = new(int)
	probeGeoURLs = nil
	for _, body := range answers {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			*asked++
			if body == "" {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		probeGeoURLs = append(probeGeoURLs, srv.URL)
	}
	probeNameFile = filepath.Join(t.TempDir(), "probe-name")
	probeName = ""
	config.CLIConfig.Report.Slug = slug
	return probeNameFile, asked
}

func mustSlug(t *testing.T, want string) {
	t.Helper()
	if got, err := ProbeSlug(); err != nil || got != want {
		t.Errorf("имя %q (%v), ждали %q", got, err, want)
	}
}

const krsk = `{"city":"Krasnoyarsk","org":"AS12389 PJSC Rostelecom"}`

// Ловит: имя из env перестало быть главным — действующие точки переименовались бы и появились на дашборде заново.
func TestProbeSlugFromEnvWins(t *testing.T) {
	file, asked := probeNameSetup(t, " ekb-home ", krsk)
	if err := os.WriteFile(file, []byte("other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSlug(t, "ekb-home")
	if *asked != 0 {
		t.Error("PROBE_SLUG задан, а сервис геолокации спрошен")
	}
}

// Ловит: точка без имени не работает; CHANGE-ME из шаблона env сошло за имя (25-12: две такие точки слились бы).
func TestProbeSlugAuto(t *testing.T) {
	for _, slug := range []string{"", "CHANGE-ME"} {
		file, _ := probeNameSetup(t, slug, krsk)
		mustSlug(t, "krasnoyarsk-rostelecom")
		if saved, _ := os.ReadFile(file); string(saved) != "krasnoyarsk-rostelecom\n" {
			t.Errorf("в файле %q", saved)
		}
	}
}

// Ловит: после перезапуска имя определяется заново — сменился провайдер, и точка на дашборде уже другая.
func TestProbeSlugSurvivesRestart(t *testing.T) {
	_, asked := probeNameSetup(t, "", krsk)
	mustSlug(t, "krasnoyarsk-rostelecom")
	mustSlug(t, "krasnoyarsk-rostelecom")
	if *asked != 1 {
		t.Errorf("сервис спрошен %d раз, ждали 1", *asked)
	}
	probeName = "" // перезапуск: в памяти пусто, файл остался
	probeGeoURLs = []string{"http://127.0.0.1:1/"}
	mustSlug(t, "krasnoyarsk-rostelecom")
}

// Ловит: первый сервис не ответил — точка без имени; оба не ответили — отчёт ушёл с пустым или выдуманным именем,
// либо неудача запомнилась навсегда.
func TestProbeSlugFallbackAndRetry(t *testing.T) {
	probeNameSetup(t, "", "", `{"city":"St Petersburg","connection":{"isp":"SkyNet LLC"}}`)
	mustSlug(t, "st-petersburg-skynet")

	file, _ := probeNameSetup(t, "", "", `{"city":"","org":"AS1 X"}`)
	if got, err := ProbeSlug(); err == nil {
		t.Errorf("имя %q без ответа сервисов, ждали ошибку", got)
	}
	if _, err := os.Stat(file); err == nil {
		t.Error("неудача сохранена в файл")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(krsk)) }))
	defer srv.Close()
	probeGeoURLs = []string{srv.URL}
	mustSlug(t, "krasnoyarsk-rostelecom")
}

// Ловит: папку для имени не примонтировали — точка не шлёт отчёты вместо предупреждения в логе.
func TestProbeSlugWithoutVolume(t *testing.T) {
	probeNameSetup(t, "", krsk)
	probeNameFile = filepath.Join(t.TempDir(), "нет", "probe-name")
	mustSlug(t, "krasnoyarsk-rostelecom")
}

// Ловит: в имени номер AS, форма собственности, кавычки или пробелы.
func TestProbeSlugFromGeo(t *testing.T) {
	for body, want := range map[string]string{
		`{"city":"Yekaterinburg","org":"AS48642 Joint stock company \"For\""}`: "yekaterinburg-for",
		`{"city":"Moscow","org":"AS8359 MTS PJSC"}`:                            "moscow-mts",
		`{"city":"Nizhny Novgorod","org":"AS1 Er-Telecom Holding"}`:            "nizhny-novgorod-er-telecom-holding",
	} {
		probeNameSetup(t, "", body)
		mustSlug(t, want)
	}
}
