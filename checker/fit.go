package checker

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"xray-checker/logger"
	"xray-checker/models"
)

// Годится ли точка. YouTube или Telegram открылись с неё напрямую — её сеть не режет, и по ней не
// видно, обходит ли хост блокировку: дашборд и алерты такой проход выбрасывают (xray_run_ok в
// ext-grafana). Поэтому хосты с негодной точки не проверяем — это только трафик. Прямые проверки идут
// каждый проход: видно, что точка негодная, а начала сеть резать — хосты снова проверяются в том же проходе.
//
// Правило — как в xray_run_ok: сайт открыт, если прошла половина прямых проверок прохода или больше.
func opensBlockedSites(rounds [][]DownloadCheck) bool {
	for _, site := range []string{"youtube", "telegram"} {
		n, ok := 0, 0
		for _, round := range rounds {
			for _, c := range round {
				if strings.Contains(strings.ToLower(c.URL), site) {
					n++
					if c.Success {
						ok++
					}
				}
			}
		}
		if n > 0 && ok*2 >= n {
			return true
		}
	}
	return false
}

// Unfit — точка негодная по последним прямым проверкам: хосты в этом проходе не проверялись.
func (pc *ProxyChecker) Unfit() bool { return pc.unfit.Load() }

// directRound — все адреса censorURL напрямую с точки, без прокси. Как браузер: отпечаток TLS и
// заголовки Chrome (browser.go); каждая проверка с нового соединения.
func (pc *ProxyChecker) directRound() []DownloadCheck {
	client := &http.Client{Transport: newBrowserTransport()}
	out := make([]DownloadCheck, len(pc.censorURL))
	for i, u := range pc.censorURL {
		out[i] = pc.checkByDownload(client, u, pc.censorMinSize)
		out[i].Via = "direct"
	}
	return out
}

// selfCheckFirst — годится ли точка, до проверки хостов. Только в первом проходе и пока точка негодная:
// у годной прямые проверки идут вместе с хостами, как раньше, и проход не удлиняется.
// false — хосты не проверять, прямые проверки уже записаны в результаты.
func (pc *ProxyChecker) selfCheckFirst(proxies []*models.ProxyConfig) bool {
	pc.directReady, pc.directDone = nil, nil
	if pc.checkMethod != "download" || len(pc.censorURL) == 0 || len(proxies) == 0 || (pc.selfChecked && !pc.Unfit()) {
		return true
	}
	rounds := make([][]DownloadCheck, min(directChecksPerRun, len(proxies)))
	var wg sync.WaitGroup
	for i := range rounds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			rounds[i] = pc.directRound()
		}()
	}
	wg.Wait()
	pc.setFit(rounds)
	if !pc.Unfit() {
		pc.directReady = rounds
		return true
	}
	logger.Warn("YouTube or Telegram opens directly at this probe — it is unfit, %d hosts not checked", len(proxies))
	for i, p := range proxies {
		if p.StableID == "" {
			p.StableID = p.GenerateStableID()
		}
		r := proxyResult{lastCheck: time.Now()}
		if i < len(rounds) {
			r.checks = rounds[i] // по ним дашборд показывает, почему точка негодная
		}
		pc.results.Store(proxyMetricKey(p), r)
	}
	return false
}

func (pc *ProxyChecker) setFit(rounds [][]DownloadCheck) {
	if len(rounds) == 0 {
		return
	}
	pc.selfChecked = true
	pc.unfit.Store(opensBlockedSites(rounds))
}

// withoutDirect — проверки без прямых: LTE-хост между своими проверками повторяет прошлый результат,
// а прямые проверки — про точку сейчас, старым там не место.
func withoutDirect(checks []DownloadCheck) []DownloadCheck {
	var out []DownloadCheck
	for _, c := range checks {
		if c.Via != "direct" {
			out = append(out, c)
		}
	}
	return out
}
