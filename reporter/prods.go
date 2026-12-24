package reporter

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"xray-checker/checker"
	"xray-checker/config"
	"xray-checker/models"
)

// prodReportURL — REPORT_URL с другим продом: .../xray-probe/<prod>/report. Прод пустой — REPORT_URL как есть.
func prodReportURL(reportURL, prod string) (string, error) {
	reportURL = strings.TrimSpace(reportURL)
	if prod == "" {
		return reportURL, nil
	}
	if ReportProd(reportURL) == "" {
		return "", fmt.Errorf("SUBSCRIPTION_URL names prod %q, but REPORT_URL is not .../xray-probe/<prod>/report", prod)
	}
	return reportURL[:strings.LastIndex(reportURL, "/xray-probe/")] + "/xray-probe/" + prod + "/report", nil
}

// prodOf — прод хоста; у подписки без имени — из REPORT_URL. Иначе «без имени» и «npvpn=…» — два отчёта на один
// адрес, и второй вытеснил бы хосты первого.
func prodOf(p *models.ProxyConfig) string {
	if p.Prod == "" {
		return ReportProd(strings.TrimSpace(config.CLIConfig.Report.URL))
	}
	return p.Prod
}

// prodsOf — проды хостов по порядку подписок ("" — REPORT_URL другого вида, прода в нём нет). Хостов нет — один пустой: отчёт, как раньше, уйдёт.
func prodsOf(proxies []*models.ProxyConfig) []string {
	var prods []string
	for _, p := range proxies {
		if prod := prodOf(p); !slices.Contains(prods, prod) {
			prods = append(prods, prod)
		}
	}
	if len(prods) == 0 {
		return []string{""}
	}
	return prods
}

func ofProd(proxies []*models.ProxyConfig, prod string) []*models.ProxyConfig {
	var out []*models.ProxyConfig
	for _, p := range proxies {
		if prodOf(p) == prod {
			out = append(out, p)
		}
	}
	return out
}

// SendReports — по отчёту на каждый прод точки. Не дошёл один — остальные всё равно уходят.
func SendReports(pc *checker.ProxyChecker, version string) error {
	return eachProd(pc, func(prod string) error { return sendReport(pc, version, prod) })
}

func eachProd(pc *checker.ProxyChecker, send func(prod string) error) error {
	var errs []error
	for _, prod := range prodsOf(pc.GetProxies()) {
		if err := send(prod); err != nil {
			errs = append(errs, fmt.Errorf("prod %q: %w", prod, err))
		}
	}
	return errors.Join(errs...)
}

func sendReport(pc *checker.ProxyChecker, version, prod string) error {
	url, err := prodReportURL(config.CLIConfig.Report.URL, prod)
	if err != nil {
		return err
	}
	return sendReportTo(pc, version, url, prod)
}
