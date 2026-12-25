package reporter

// Отчёт прохода Lifetime (lifetime.go в корне): POST /xray-lifetime/report. Отдельно от основного
// отчёта: ingest пишет из него только записи Lifetime (xray_config_lives), Node Checks и алерты не
// трогает. По записи на конфиг: конфиг без UUID, домен и IP входа, IP выхода, online.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"strings"
	"time"

	"xray-checker/checker"
	"xray-checker/config"
	"xray-checker/logger"
	"xray-checker/models"
)

type lifetimeProxy struct {
	Prod         string          `json:"prod"`
	Subscription string          `json:"subscription,omitempty"` // домен подписки (провайдер)
	Name         string          `json:"name"`
	Protocol     string          `json:"protocol"`
	Transport    string          `json:"transport,omitempty"` // tcp, ws, xhttp, grpc…
	ConfigHash   string          `json:"config_hash"`
	Config       json.RawMessage `json:"config,omitempty"` // outbound без UUID/пароля (StrippedConfig)
	Domain       string          `json:"domain,omitempty"` // домен входа; нет — вход сразу IP
	EntryIP      string          `json:"entry_ip"`
	Port         int             `json:"port"`
	ExitIP       string          `json:"exit_ip,omitempty"` // "" — не узнали (проверка не прошла)
	Online       bool            `json:"online"`
}

type lifetimePayload struct {
	Probe          probeMeta       `json:"probe"`
	CheckedAt      time.Time       `json:"checked_at"`
	CheckerVersion string          `json:"checker_version,omitempty"`
	Proxies        []lifetimeProxy `json:"proxies"`
	// домен подписки -> полный адрес (секрет): ingest хранит для кнопки «скопировать» на дашборде
	Subscriptions map[string]string `json:"subscriptions,omitempty"`
	// домены подписок, которые в этом проходе не скачались и подменить их нечем: их конфиги не проверяли,
	// ingest не считает их отсутствие пропуском
	SkippedSubscriptions []string `json:"skipped_subscriptions,omitempty"`
}

// LifetimeReportURL — адрес отчёта Lifetime у того же ingest'а: REPORT_URL .../xray-probe/<prod>/report
// -> .../xray-lifetime/report. Не тот вид — "".
func LifetimeReportURL(reportURL string) string {
	i := strings.LastIndex(reportURL, "/xray-probe/")
	if i < 0 || !strings.HasSuffix(reportURL, "/report") {
		return ""
	}
	return reportURL[:i] + "/xray-lifetime/report"
}

// ReportProd — прод из REPORT_URL (.../xray-probe/<prod>/report): прод своих подписок. Не тот вид — "".
func ReportProd(reportURL string) string {
	i := strings.LastIndex(reportURL, "/xray-probe/")
	if i < 0 || !strings.HasSuffix(reportURL, "/report") {
		return ""
	}
	return strings.TrimSuffix(reportURL[i+len("/xray-probe/"):], "/report")
}

// SendLifetimeReport — результаты прохода Lifetime (чужие подписки) по configs, как их проверил pc:
// жив — скачался адрес прохода (YouTube) через конфиг. skipped — подписки, которые не скачались.
func SendLifetimeReport(pc *checker.ProxyChecker, configs []*models.ProxyConfig, skipped []string,
	version, url string) error {
	return sendLifetime(pc, configs, skipped, version, url, func(c *models.ProxyConfig) bool {
		ok, _, _, _ := pc.GetProxyResultByStableID(c.StableID)
		return ok
	})
}

// SendOwnLifetimeReport — свои конфиги по результатам основного прохода (отдельно их не проверяем):
// жив — через хост скачался YouTube, как у чужих. Прод — из REPORT_URL. Без проверки YouTube в результате
// (LTE в лёгком проходе, метод не download) — по общему online.
func SendOwnLifetimeReport(pc *checker.ProxyChecker, version string) error {
	return eachProd(pc, func(prod string) error { return sendOwnLifetime(pc, version, prod) })
}

func sendOwnLifetime(pc *checker.ProxyChecker, version, prod string) error {
	url := LifetimeReportURL(config.CLIConfig.Report.URL)
	if url == "" || prod == "" {
		return fmt.Errorf("REPORT_URL is not .../xray-probe/<prod>/report")
	}
	var configs []*models.ProxyConfig
	for _, p := range ofProd(pc.GetProxies(), prod) {
		c := *p
		c.Prod = prod
		if link := strings.TrimSpace(c.SubURL); link != "" {
			// домен подписки — у записи, полный адрес — для кнопки «скопировать» на дашборде
			c.SubName, c.SubURL = subHost(link), link
		}
		configs = append(configs, &c)
	}
	return sendLifetime(pc, configs, nil, version, url, func(c *models.ProxyConfig) bool {
		return OwnAlive(checker.IsRU(c.Name), pc.GetDownloadChecksByStableID(c.StableID), func() bool {
			ok, _, _, _ := pc.GetProxyResultByStableID(c.StableID)
			return ok
		})
	})
}

// OwnAlive — жив ли свой конфиг по проверкам основного прохода: YouTube через хост скачался. Через хост РФ (ru)
// YouTube работать не обязан — хватит Т-Банка. Госуслуги не в счёт: упали они сами — серверы живы.
// Таких проверок нет — fallback (общий online).
func OwnAlive(ru bool, checks []checker.DownloadCheck, fallback func() bool) bool {
	checked := false
	for _, ch := range checks {
		if ch.Via == "xray" && (strings.Contains(ch.URL, "youtube") || ru && strings.Contains(ch.URL, "tbank")) {
			if ch.Success {
				return true
			}
			checked = true
		}
	}
	if checked {
		return false
	}
	return fallback()
}

// subHost — домен подписки по её адресу; не разобрали — как есть.
func subHost(raw string) string {
	if u, err := neturl.Parse(raw); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return raw
}

func sendLifetime(pc *checker.ProxyChecker, configs []*models.ProxyConfig, skipped []string, version, url string,
	alive func(*models.ProxyConfig) bool) error {
	slug := strings.TrimSpace(config.CLIConfig.Report.Slug)
	if slug == "" {
		return fmt.Errorf("PROBE_SLUG is required for lifetime report")
	}
	token := strings.TrimSpace(config.CLIConfig.Report.Token)
	if token == "" {
		return fmt.Errorf("REPORT_TOKEN is required for lifetime report")
	}

	payload := lifetimePayload{
		Probe:                probeMeta{Slug: slug, Name: slug},
		CheckedAt:            time.Now().UTC(),
		CheckerVersion:       version,
		SkippedSubscriptions: skipped,
	}
	online := 0
	for _, c := range configs {
		if c.ConfigHash == "" {
			continue // без хеша записи нет (не JSON-outbound)
		}
		ok := alive(c)
		if ok {
			online++
		}
		if c.SubName != "" && c.SubURL != "" {
			if payload.Subscriptions == nil {
				payload.Subscriptions = map[string]string{}
			}
			payload.Subscriptions[c.SubName] = c.SubURL
		}
		payload.Proxies = append(payload.Proxies, lifetimeProxy{
			Prod:         c.Prod,
			Subscription: c.SubName,
			Name:         c.Name,
			Protocol:     c.Protocol,
			Transport:    c.Type,
			ConfigHash:   c.ConfigHash,
			Config:       c.ConfigJSON,
			Domain:       c.EntryDomain,
			EntryIP:      c.Server,
			Port:         c.Port,
			ExitIP:       pc.GetExitIPByStableID(c.StableID),
			Online:       ok,
		})
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: 30 * time.Second}
	var lastErr error
	for attempt := 1; attempt <= 3; attempt++ {
		req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
		} else {
			respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 300 {
				logger.Info("Lifetime report sent to %s (online=%d/%d)", url, online, len(payload.Proxies))
				return nil
			}
			lastErr = fmt.Errorf("unexpected status %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
			if resp.StatusCode < 500 {
				return lastErr
			}
		}
		if attempt < 3 {
			time.Sleep(time.Duration(attempt) * time.Second)
		}
	}
	return lastErr
}
