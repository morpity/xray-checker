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

// directRounds — прямые проверки одного прохода: directChecksPerRun раз на всю точку, сколько бы продов
// она ни проверяла. Результат идёт первым хостам каждого прода: у прода свой отчёт, и по прямым
// проверкам в нём дашборд решает, рабочая ли точка.
type directRounds struct {
	mu     sync.Mutex
	rounds []func() []DownloadCheck // каждая выполняется один раз, повторный вызов ждёт и берёт готовое
	taken  map[string]int           // прод -> сколько хостов уже получили
	done   [][]DownloadCheck
}

func (pc *ProxyChecker) newDirectRounds() *directRounds {
	d := &directRounds{taken: map[string]int{}}
	if len(pc.censorURL) == 0 {
		return d
	}
	for range directChecksPerRun {
		d.rounds = append(d.rounds, sync.OnceValue(func() []DownloadCheck {
			round := pc.directRound()
			d.mu.Lock()
			defer d.mu.Unlock()
			d.done = append(d.done, round)
			return round
		}))
	}
	return d
}

// take — проверка для очередного хоста прода; nil — его первые хосты уже получили свои.
func (d *directRounds) take(prod string) func() []DownloadCheck {
	if d == nil {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	n := d.taken[prod]
	if n >= len(d.rounds) {
		return nil
	}
	d.taken[prod]++
	return d.rounds[n]
}

func (d *directRounds) results() [][]DownloadCheck {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.done
}

// selfCheckFirst — годится ли точка, до проверки хостов. Только в первом проходе и пока точка негодная:
// у годной прямые проверки идут вместе с хостами, и проход не удлиняется.
// false — хосты не проверять, прямые проверки уже записаны в результаты.
func (pc *ProxyChecker) selfCheckFirst(proxies []*models.ProxyConfig) bool {
	pc.direct = pc.newDirectRounds()
	if pc.checkMethod != "download" || len(pc.censorURL) == 0 || len(proxies) == 0 || (pc.selfChecked && !pc.Unfit()) {
		return true
	}
	var wg sync.WaitGroup
	for _, round := range pc.direct.rounds[:min(directChecksPerRun, len(proxies))] {
		wg.Add(1)
		go func() {
			defer wg.Done()
			round()
		}()
	}
	wg.Wait()
	pc.setFit(pc.direct.results())
	if !pc.Unfit() {
		return true
	}
	logger.Warn("YouTube or Telegram opens directly at this probe — it is unfit, %d hosts not checked", len(proxies))
	for _, p := range proxies {
		if p.StableID == "" {
			p.StableID = p.GenerateStableID()
		}
		r := proxyResult{lastCheck: time.Now()}
		if round := pc.direct.take(p.Prod); round != nil {
			r.checks = round() // по ним дашборд показывает, почему точка негодная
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
