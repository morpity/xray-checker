package reporter

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"xray-checker/config"
	"xray-checker/logger"
)

// Имя точки — ключ, по которому ingest отличает точки: IP для этого не годится (у домашнего интернета меняется,
// у двух точек за одним роутером общий). PROBE_SLUG не задан — точка один раз называет себя «город-провайдер» по
// своему IP и сохраняет имя в файл: сменится провайдер или IP — точка останется той же.
var (
	probeNameFile = "/data/probe-name"
	// сервисы по очереди: ответил первый — второй не спрашиваем
	probeGeoURLs = []string{"https://ipinfo.io/json", "https://ipwho.is/"}

	probeNameMu sync.Mutex
	probeName   string
)

// заглушка из шаблона env: забыли поменять — это не имя (две точки CHANGE-ME слились бы в одну)
const probeNameStub = "change-me"

const probeNameMax = 64

var (
	notSlug = regexp.MustCompile(`[^a-z0-9]+`)
	asPref  = regexp.MustCompile(`(?i)^AS\d+\s+`)
	// форма собственности в названии провайдера: «PJSC Rostelecom» → rostelecom
	legalForm = regexp.MustCompile(`(?i)\b(joint[ -]stock company|limited liability company|public|closed|open|company|pjsc|ojsc|cjsc|zao|pao|oao|ooo|jsc|llc|ltd|inc|gmbh|co)\b`)
)

func slugify(s string) string {
	s = strings.Trim(notSlug.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if len(s) > probeNameMax {
		s = strings.Trim(s[:probeNameMax], "-")
	}
	return s
}

// ProbeSlug — имя точки: PROBE_SLUG, иначе сохранённое, иначе «город-провайдер». Не узнали (нет сети) — ошибка,
// отчёт этого прохода не уйдёт, на следующем спросим снова.
func ProbeSlug() (string, error) {
	if slug := strings.TrimSpace(config.CLIConfig.Report.Slug); slug != "" && !strings.EqualFold(slug, probeNameStub) {
		return slug, nil
	}
	probeNameMu.Lock()
	defer probeNameMu.Unlock()
	if probeName != "" {
		return probeName, nil
	}
	saved, err := os.ReadFile(probeNameFile)
	if name := slugify(string(saved)); err == nil && name != "" {
		probeName = name
		logger.Info("Probe name: %s (from %s)", name, probeNameFile)
		return name, nil
	}
	name, err := lookupProbeName()
	if err != nil {
		return "", fmt.Errorf("probe name is unknown, set PROBE_SLUG or wait for the next cycle: %w", err)
	}
	probeName = name
	if err := saveProbeName(name); err != nil {
		logger.Warn("Probe name: %s, not saved (%v): mount a volume at %s or set PROBE_SLUG, otherwise a new provider means a new probe",
			name, err, filepath.Dir(probeNameFile))
	} else {
		logger.Info("Probe name: %s (saved to %s)", name, probeNameFile)
	}
	return name, nil
}

// saveProbeName — через временный файл: оборвалась запись — не останется половина имени.
func saveProbeName(name string) error {
	tmp := probeNameFile + ".tmp"
	if err := os.WriteFile(tmp, []byte(name+"\n"), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, probeNameFile)
}

func lookupProbeName() (string, error) {
	// напрямую, как прямые проверки: без прокси из переменных окружения
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 8 * time.Second}
	var last error
	for _, url := range probeGeoURLs {
		name, err := askProbeGeo(client, url)
		if err == nil {
			return name, nil
		}
		last = err
	}
	return "", last
}

func askProbeGeo(client *http.Client, url string) (string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: HTTP status %d", url, resp.StatusCode)
	}
	// ipinfo.io: city, org («AS12389 PJSC Rostelecom»); ipwho.is: city, connection.isp
	var geo struct {
		City       string `json:"city"`
		Org        string `json:"org"`
		Connection struct {
			ISP string `json:"isp"`
		} `json:"connection"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&geo); err != nil {
		return "", fmt.Errorf("%s: %w", url, err)
	}
	isp := geo.Org
	if isp == "" {
		isp = geo.Connection.ISP
	}
	city, provider := slugify(geo.City), slugify(legalForm.ReplaceAllString(asPref.ReplaceAllString(isp, ""), " "))
	if city == "" || provider == "" {
		return "", fmt.Errorf("%s: no city or provider in the answer", url)
	}
	return slugify(city + "-" + provider), nil
}
