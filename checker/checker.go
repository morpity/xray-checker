package checker

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"xray-checker/logger"
	"xray-checker/metrics"
	"xray-checker/models"
)

// Прямых проверок (censorURL) за проход: интернет пробы от хоста не зависит,
// поэтому не на каждый хост, а на первые directChecksPerRun проверяемых.
// Для правила «открылось большинство» нечётное число без ничьих.
const directChecksPerRun = 5

type ProxyChecker struct {
	proxies          []*models.ProxyConfig
	startPort        int
	ipCheck          string
	ipCheckFallback  string // выходной IP через хост, если ipCheck не ответил IP
	currentIP        string
	httpClient       *http.Client
	results          sync.Map // proxyMetricLabels -> proxyResult
	ipInitialized    bool
	ipCheckTimeout   int
	genMethodURL     string
	downloadURL      []string
	downloadTimeout  int
	downloadMinSize  int64
	censorURL        []string      // адреса прямой проверки с пробы, без прокси
	censorMinSize    int64         // порог прямой проверки, байт
	pingURL          []string      // пинг через хост как в INCY (checkByPing), каждый адрес отдельно; пусто — без пинга
	pingTimeout      time.Duration // сколько ждать ответа на пинг
	telegramDC       string        // дата-центр Telegram (checkByTelegramDC); пусто — без проверки
	ruURL            []string      // сайты только для хостов РФ (ru.go)
	checkMethod      string
	checkConcurrency int           // max proxies checked in parallel per cycle; 0 = unlimited
	direct           *directRounds // прямые проверки прохода, общие для всех продов (fit.go)
	selfChecked      bool          // годность точки уже узнавали
	unfit            atomic.Bool   // точка негодная (fit.go)
	lte              lteMode       // реже и легче для дорогих хостов (LTE); пусто — выключено
	lteRuns          sync.Map      // proxyMetricLabels -> *lteState
	sitesEvery       time.Duration // сайты через хост — раз в столько (sitesDue)
	sitesNext        sync.Map      // proxyMetricLabels -> time.Time, когда качать снова
	mu               sync.RWMutex
}

// proxyResult is the latest check outcome for one proxy. Metrics are rendered from
// these at scrape time (a pull model), so there is no separate metric state to keep
// in sync and no series to delete — the metrics collector simply reflects whatever
// results exist for the current proxy set.
type proxyResult struct {
	status    bool
	latency   time.Duration
	lastCheck time.Time
	checks    []DownloadCheck // по одной на каждый адрес скачивания; nil для методов ip/status
	exitIP    string          // IP выхода в интернет через хост (у каскада — выходная нода); пусто — не узнали
}

// DownloadCheck — результат скачивания одного адреса: через прокси (xray)
// или напрямую с пробы.
type DownloadCheck struct {
	URL     string        // что скачивали
	Via     string        // "xray" — через прокси, "direct" — напрямую с пробы
	Success bool          // получено не меньше minSize байт (свой порог у xray и у direct)
	Bytes   int64         // сколько байт пришло до успеха, ошибки или таймаута
	TTFB    time.Duration // время до первого байта ответа
	Total   time.Duration // время до остановки скачивания
	Error   string        // пусто, если ошибки не было
}

func NewProxyChecker(proxies []*models.ProxyConfig, startPort int, ipCheckURL string, ipCheckTimeout int, genMethodURL string, downloadURL []string, downloadTimeout int, downloadMinSize int64, censorURL []string, censorMinSize int64, checkMethod string, checkConcurrency int) *ProxyChecker {
	return &ProxyChecker{
		proxies:   proxies,
		startPort: startPort,
		ipCheck:   ipCheckURL,
		httpClient: &http.Client{
			Timeout: time.Second * time.Duration(ipCheckTimeout),
		},
		ipCheckTimeout:   ipCheckTimeout,
		genMethodURL:     genMethodURL,
		downloadURL:      downloadURL,
		downloadTimeout:  downloadTimeout,
		downloadMinSize:  downloadMinSize,
		censorURL:        nonEmpty(censorURL), // пусто — прямых проверок нет (проход Lifetime)
		censorMinSize:    censorMinSize,
		checkMethod:      checkMethod,
		checkConcurrency: checkConcurrency,
	}
}

// lteMode — проверка дорогих по трафику хостов (имя содержит match, обычно «[LTE]»):
// пока хост online — раз в everyRuns проходов, а скачивание сайтов раз в heavyEvery таких проверок,
// в остальных проходах в отчёт идёт последний удачный результат. Не прошёл — проверяется каждый
// проход целиком, как обычный: неудача не повторяется из кеша, правило алертов (N провалов подряд) то же.
// Адреса, содержащие siteMatch (YouTube), — с порогом siteMinSize: открылся ли сайт, видно и по меньшему куску.
type lteMode struct {
	match       string
	everyRuns   int
	heavyEvery  int
	siteMatch   string
	siteMinSize int64
}

// siteWindow — сколько байт сайт может прислать через хост вперёд, пока мы не прочитали прежние (окно потока
// HTTP/2). Без него главная YouTube приходила куском в 100+ КБ, хотя читаем мы 17 (23-12).
const siteWindow = 8 << 10

// hostTransport — запросы через хост. Без сжатия: порог скачивания — байты в сети, а не после распаковки.
func hostTransport(proxy func(*http.Request) (*url.URL, error)) *http.Transport {
	return &http.Transport{
		Proxy:              proxy,
		DisableKeepAlives:  true,
		DisableCompression: true,
		HTTP2:              &http.HTTP2Config{MaxReceiveBufferPerStream: siteWindow},
	}
}

// SetSitesEvery — сайты и выходной IP через обычный хост берём раз в every, а не каждый проход: это почти весь
// трафик точки. Пинг и Telegram — каждый проход; хост упал или ожил — сайты сразу (sitesNow). У работающего
// LTE своё расписание (lteMode). 0 — каждый проход.
func (pc *ProxyChecker) SetSitesEvery(every time.Duration) { pc.sitesEvery = every }

// sitesDue — подошёл ли срок качать сайты через хост. Срок отсчитывается от прошлого срока, а не от проверки:
// проходы идут раз в 2 минуты, и «раз в 5» выходит через 6 и 4, а не всегда через 6.
func (pc *ProxyChecker) sitesDue(key proxyMetricLabels, now time.Time) bool {
	var due time.Time
	if v, ok := pc.sitesNext.Load(key); ok {
		due = v.(time.Time)
	}
	if now.Before(due) {
		return false
	}
	next := due.Add(pc.sitesEvery)
	if !next.After(now) {
		next = now.Add(pc.sitesEvery)
	}
	pc.sitesNext.Store(key, next)
	return true
}

// sitesNow — качать ли сайты в этом проходе: подошёл срок (due) или пинг с Telegram разошлись с прошлым
// состоянием хоста. Работал и не ответил — сразу видно, что с сайтами; лежал и ответил — без сайтов online не
// поставим. Лежит и не отвечает — ждём срока: каждый проход качать сайты через лежащий хост — трафик впустую.
func (pc *ProxyChecker) sitesNow(key proxyMetricLabels, prev *proxyResult, due, answers bool, now time.Time) bool {
	if due || prev == nil {
		return true
	}
	if answers == prev.status {
		return false
	}
	pc.sitesNext.Store(key, now.Add(pc.sitesEvery))
	return true
}

type lteState struct {
	run, checkRun, checks int // номер прохода; проход последней проверки; проверок с последнего скачивания
}

// SetLTE включает lteMode; пустой match — выключено.
func (pc *ProxyChecker) SetLTE(match string, everyRuns, heavyEvery int, siteMatch string, siteMinSize int64) {
	pc.lte = lteMode{match: strings.TrimSpace(match), everyRuns: max(everyRuns, 1), heavyEvery: max(heavyEvery, 1),
		siteMatch: strings.TrimSpace(siteMatch), siteMinSize: siteMinSize}
}

// ltePlan — для хоста LTE в этом проходе: проверять ли вообще и скачивать ли сайты.
// prev — прошлый результат: только удачный разрешает пропуск и кеш.
func (pc *ProxyChecker) ltePlan(key proxyMetricLabels, prev *proxyResult) (check, heavy bool) {
	v, _ := pc.lteRuns.LoadOrStore(key, &lteState{})
	st := v.(*lteState)
	pc.mu.Lock()
	defer pc.mu.Unlock()
	st.run++
	ok := prev != nil && prev.status && len(prev.checks) > 0
	if ok && st.checkRun > 0 && st.run-st.checkRun < pc.lte.everyRuns {
		return false, false
	}
	st.checkRun = st.run
	heavy = !ok || st.checks == 0 || st.checks >= pc.lte.heavyEvery
	if heavy {
		st.checks = 1
	} else {
		st.checks++
	}
	return true, heavy
}

// SetPing включает пинг через каждый хост (checkByPing) в методе download:
// хост online, только если пинг ответил не позже timeout. Пустой url — без пинга.
// SetIPCheckFallback — второй сервис выходного IP через хост: первый (PROXY_IP_CHECK_URL) не ответил IP —
// спрашиваем этот. sweetplace режет api.ipify.org, а icanhazip пропускает. "" — без запасного.
func (pc *ProxyChecker) SetIPCheckFallback(url string) {
	pc.ipCheckFallback = strings.TrimSpace(url)
}

func (pc *ProxyChecker) SetPing(urls []string, timeout time.Duration) {
	pc.pingURL = nil
	for _, u := range urls {
		if u = strings.TrimSpace(u); u != "" { // PROXY_PING_URL="" — пинг выключен
			pc.pingURL = append(pc.pingURL, u)
		}
	}
	pc.pingTimeout = timeout
}

// SetTelegramDC включает проверку Telegram как в приложении (checkByTelegramDC): тайм-аут
// и 2 из 3 попыток — как у пинга. Пустой url — без проверки.
// nonEmpty — адреса без пустых: пустая переменная окружения даёт [""], а не пустой список.
func nonEmpty(urls []string) []string {
	var out []string
	for _, u := range urls {
		if u = strings.TrimSpace(u); u != "" {
			out = append(out, u)
		}
	}
	return out
}

func (pc *ProxyChecker) SetTelegramDC(url string) {
	pc.telegramDC = strings.TrimSpace(url)
}

// GetCurrentIP — публичный IP пробы, узнанный в начале текущего прохода.
// До первого прохода узнаёт его сам.
func (pc *ProxyChecker) GetCurrentIP() (string, error) {
	pc.mu.RLock()
	ip, ok := pc.currentIP, pc.ipInitialized
	pc.mu.RUnlock()
	if ok && ip != "" {
		return ip, nil
	}
	return pc.RefreshCurrentIP()
}

// RefreshCurrentIP узнаёт публичный IP пробы заново, напрямую — так же, как ходят
// прямые проверки (без прокси из переменных окружения). Вызывается в начале каждого
// прохода: IP в отчёте — тот, с которого шли проверки. Если на машине включат VPN,
// IP (и AS на дашборде) сменится на следующем проходе.
func (pc *ProxyChecker) RefreshCurrentIP() (string, error) {
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true},
		Timeout:   pc.httpClient.Timeout,
	}
	resp, err := client.Get(pc.ipCheck)
	if err != nil {
		return "", fmt.Errorf("error getting current IP: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("error getting current IP: HTTP status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("error reading response: %v", err)
	}

	ip := strings.TrimSpace(string(body))
	pc.mu.Lock()
	pc.currentIP = ip
	pc.ipInitialized = true
	pc.mu.Unlock()
	return ip, nil
}

func (pc *ProxyChecker) CheckProxy(proxy *models.ProxyConfig) {
	pc.checkProxyInternal(proxy)
}

// proxyMetricLabels is the full Prometheus label set for a proxy. It doubles as the
// in-memory map key, so series can be deleted exactly from their labels without
// parsing a packed string (proxy names may legitimately contain any character).
type proxyMetricLabels struct {
	protocol  string
	address   string
	name      string
	subName   string
	stableID  string
	groupName string
}

func proxyMetricKey(proxy *models.ProxyConfig) proxyMetricLabels {
	return proxyMetricLabels{
		protocol:  proxy.Protocol,
		address:   fmt.Sprintf("%s:%d", proxy.Server, proxy.Port),
		name:      proxy.Name,
		subName:   proxy.SubName,
		stableID:  proxy.StableID,
		groupName: proxy.GroupName,
	}
}

func (pc *ProxyChecker) checkProxyInternal(proxy *models.ProxyConfig) {
	if proxy.StableID == "" {
		proxy.StableID = proxy.GenerateStableID()
	}

	metricKey := proxyMetricKey(proxy)

	storeResult := func(status bool, latency time.Duration, checks []DownloadCheck, exitIP string) {
		pc.results.Store(metricKey, proxyResult{
			status:    status,
			latency:   latency,
			lastCheck: time.Now(),
			checks:    checks,
			exitIP:    exitIP,
		})
	}

	setFailed := func() {
		storeResult(false, 0, nil, "")
	}

	proxyURL := fmt.Sprintf("socks5://127.0.0.1:%d", pc.startPort+proxy.Index)
	proxyURLParsed, err := url.Parse(proxyURL)
	if err != nil {
		logger.Error("Error parsing proxy URL %s: %v", proxyURL, err)
		setFailed()

		return
	}

	client := &http.Client{
		Transport: hostTransport(http.ProxyURL(proxyURLParsed)),
		Timeout:   time.Second * time.Duration(pc.ipCheckTimeout),
	}

	var checkSuccess bool
	var checkErr error
	var logMessage string
	var latency time.Duration

	if pc.checkMethod == "ip" {
		checkSuccess, logMessage, latency, checkErr = pc.checkByIP(client)
	} else if pc.checkMethod == "status" {
		checkSuccess, logMessage, latency, checkErr = pc.checkByGen(client)
	} else if pc.checkMethod == "download" {
		if len(pc.downloadURL) == 0 {
			logger.Error("%s | download URL not configured", proxy.Name)
			setFailed()
			return
		}

		// LTE: пропуск прохода или без скачивания сайтов (lteMode)
		lte := pc.lte.match != "" && strings.Contains(proxy.Name, pc.lte.match)
		heavy := true
		var prev *proxyResult
		if v, ok := pc.results.Load(metricKey); ok {
			r := v.(proxyResult)
			prev = &r
		}
		if lte {
			var check bool
			if check, heavy = pc.ltePlan(metricKey, prev); !check {
				kept := *prev
				kept.checks = withoutDirect(prev.checks)
				pc.results.Store(metricKey, kept)
				return
			}
		}
		if !lte || prev == nil || !prev.status { // LTE не прошёл — дальше как обычный хост
			heavy = pc.sitesDue(metricKey, time.Now())
		}

		// Свои адреса напрямую с пробы, без прокси (censorURL): есть ли интернет у самой
		// пробы в тот же момент. Идут параллельно с проверками через xray.
		// Не у каждого хоста: у первых directChecksPerRun каждого прода.
		var direct []DownloadCheck
		var wg sync.WaitGroup
		if round := pc.direct.take(proxy.Prod); round != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				direct = round()
			}()
		}

		ru := pc.ru(proxy.Name)
		failed := 0
		add := func(to []DownloadCheck, c DownloadCheck) []DownloadCheck {
			c.Via = "xray"
			if !c.Success && !(ru && strings.Contains(c.URL, "youtube")) { // хост РФ: YouTube только показываем
				failed++
			}
			return append(to, c)
		}
		// Каждый адрес пинга — отдельная проверка. Пинг и Telegram — до сайтов: от них зависит, качать ли сайты.
		var alive []DownloadCheck
		for _, u := range pc.pingURL {
			alive = add(alive, checkByPingMajority(client, u, pc.pingTimeout))
		}
		if pc.telegramDC != "" && !ru {
			alive = add(alive, majority(func() DownloadCheck { return checkByTelegramDC(client, pc.telegramDC, pc.pingTimeout) }))
		}
		sites := pc.sitesNow(metricKey, prev, heavy, failed == 0, time.Now())

		// В отчёте сайты первыми: задержка хоста ниже — TTFB первого сайта.
		var checks []DownloadCheck
		cached := map[int]bool{} // номера проверок из кеша: в лог не пишем, их не качали
		siteURLs := pc.downloadURL
		if ru {
			siteURLs = append(slices.Clone(siteURLs), pc.ruURL...)
		}
		for _, u := range siteURLs {
			if !sites {
				// без скачивания: прошлый результат этого адреса
				if c, ok := prevCheck(prev, u); ok {
					cached[len(checks)] = true
					checks = add(checks, c)
					continue
				}
			}
			minSize := pc.downloadMinSize
			if lte && pc.lte.siteMatch != "" && strings.Contains(u, pc.lte.siteMatch) && pc.lte.siteMinSize > 0 {
				minSize = pc.lte.siteMinSize
			}
			if ru && strings.Contains(u, "gosuslugi") {
				minSize = min(minSize, ruMinSize)
			}
			checks = add(checks, pc.checkByDownload(siteClient(client, u), u, minSize))
		}
		checks = append(checks, alive...)

		// IP выхода в интернет через хост (у каскада — выходная нода) — вместе с сайтами. Не спрашивали или не
		// узнали (хост лежит, вместо IP пришло что-то другое) — пусто: прошлый IP не повторяем, иначе он затрёт
		// свежий, узнанный другой точкой. Последний известный хранит ingest (xray_host_exits).
		exitIP := ""
		if sites {
			ip, _, err := pc.exitIP(client, pc.ipCheck)
			if (err != nil || net.ParseIP(ip) == nil) && pc.ipCheckFallback != "" {
				ip, _, err = pc.exitIP(client, pc.ipCheckFallback)
			}
			if err == nil && net.ParseIP(ip) != nil {
				exitIP = ip
			}
		}
		wg.Wait()
		checks = append(checks, direct...)

		for i, x := range checks {
			if cached[i] {
				continue
			}
			if x.Success {
				logger.Result("%s | %s | %s | Success | %d bytes | TTFB: %s | Total: %s", proxy.Name, x.Via, x.URL, x.Bytes, x.TTFB, x.Total)
			} else {
				logger.Error("%s | %s | %s | Failed | %d bytes | TTFB: %s | Total: %s | %s", proxy.Name, x.Via, x.URL, x.Bytes, x.TTFB, x.Total, x.Error)
			}
		}

		// С этой пробы хост online, только если через xray скачались все адреса
		// и прошёл пинг (если включён); что не прошло — в checks. Это единственное место правила:
		// дашборды и алерты берут online как есть.
		// TODO: возможно, лучше перенести правило в БД ext-grafana (VIEW поверх
		// xray_probe_checks): тогда для его смены не придётся обновлять каждую пробу.
		// Задержка — как раньше: TTFB первого адреса.
		storeResult(failed == 0, checks[0].TTFB, checks, exitIP)
		return
	} else {
		logger.Error("Invalid check method: %s", pc.checkMethod)
		return
	}

	if checkErr != nil {
		logger.Error("%s | %v", proxy.Name, checkErr)
		setFailed()

		return
	}

	if !checkSuccess {
		logger.Error("%s | Failed | %s | Latency: %s", proxy.Name, logMessage, latency)
		setFailed()
	} else {
		logger.Result("%s | Success | %s | Latency: %s", proxy.Name, logMessage, latency)
		storeResult(true, latency, nil, "")
	}
}

// prevCheck — прошлая проверка адреса u через xray. Неудачную повторяет только лежащий хост: ответил —
// сайты качаются заново (sitesNow), поэтому старая неудача рабочий хост не держит.
func prevCheck(prev *proxyResult, u string) (DownloadCheck, bool) {
	if prev == nil {
		return DownloadCheck{}, false
	}
	for _, c := range prev.checks {
		if c.Via == "xray" && c.URL == u {
			return c, true
		}
	}
	return DownloadCheck{}, false
}

func (pc *ProxyChecker) checkByIP(client *http.Client) (bool, string, time.Duration, error) {
	proxyIP, ttfb, err := pc.exitIP(client, pc.ipCheck)
	if err != nil {
		return false, "", ttfb, err
	}

	logMessage := fmt.Sprintf("Source IP: %s | Proxy IP: %s", pc.currentIP, proxyIP)
	return proxyIP != pc.currentIP, logMessage, ttfb, nil
}

// exitIP — IP, с которого трафик через хост выходит в интернет (у каскада — выходная нода):
// спрашивает PROXY_IP_CHECK_URL через туннель. Возвращает тело ответа без пробелов и перевода строки — так же,
// как RefreshCurrentIP свой IP: иначе "1.1.1.1\n" != "1.1.1.1" и метод ip считает туннель рабочим — и время до первого байта.
func (pc *ProxyChecker) exitIP(client *http.Client, url string) (string, time.Duration, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", 0, err
	}

	var ttfb time.Duration
	start := time.Now()
	trace := &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			ttfb = time.Since(start)
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(context.Background(), trace))

	resp, err := client.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", ttfb, err
	}

	return strings.TrimSpace(string(body)), ttfb, nil
}

func (pc *ProxyChecker) checkByGen(client *http.Client) (bool, string, time.Duration, error) {
	req, err := http.NewRequest("GET", pc.genMethodURL, nil)
	if err != nil {
		return false, "", 0, err
	}

	var ttfb time.Duration
	start := time.Now()
	trace := &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			ttfb = time.Since(start)
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(context.Background(), trace))

	resp, err := client.Do(req)
	if err != nil {
		return false, "", 0, err
	}
	defer resp.Body.Close()

	logMessage := fmt.Sprintf("Status: %d", resp.StatusCode)
	return resp.StatusCode >= 200 && resp.StatusCode < 300, logMessage, ttfb, nil
}

func (pc *ProxyChecker) checkByDownload(client *http.Client, targetURL string, minSize int64) DownloadCheck {
	check := DownloadCheck{URL: targetURL}

	if targetURL == "" {
		check.Error = "download URL not configured"
		return check
	}

	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		check.Error = err.Error()
		return check
	}

	var ttfb time.Duration
	start := time.Now()
	trace := &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			ttfb = time.Since(start)
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(context.Background(), trace))

	downloadClient := &http.Client{
		Transport: client.Transport,
		Timeout:   time.Second * time.Duration(pc.downloadTimeout),
	}

	resp, err := downloadClient.Do(req)
	if err != nil {
		check.TTFB = ttfb
		check.Total = time.Since(start)
		check.Error = err.Error()
		return check
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		check.TTFB = ttfb
		check.Total = time.Since(start)
		check.Error = fmt.Sprintf("HTTP status: %d", resp.StatusCode)
		return check
	}

	totalBytes := int64(0)
	buffer := make([]byte, 8192)

	for {
		n, err := resp.Body.Read(buffer)
		if n > 0 {
			totalBytes += int64(n)
		}

		if totalBytes >= minSize {
			break
		}

		if err == io.EOF {
			break
		}
		if err != nil {
			check.Error = fmt.Sprintf("download error after %d bytes: %v", totalBytes, err)
			break
		}
	}

	check.TTFB = ttfb
	check.Total = time.Since(start)
	check.Bytes = totalBytes
	check.Success = totalBytes >= minSize
	return check
}

// checkByPing — пинг через прокси, как «INCY Ping» в клиенте INCY: один GET без
// перенаправлений, успех — ответ 200–399 не позже timeout. Сайты через хост могут
// скачиваться, но если ответа приходится ждать дольше timeout, клиентом через хост
// пользоваться нельзя. Тело не читаем: важно только, как быстро пришёл ответ.
// Пинг за проход — до pingAttempts попыток подряд (каждая — новое соединение, keep-alive выключен).
// Первая прошла — готово: пинг и Telegram идут каждый проход, вторая попытка у работающего хоста — половина
// их трафика (23-12). Не прошла — нужны pingNeed удачных из pingAttempts: один провал — лотерея (у хоста
// с хвостом задержек ответ иногда дольше тайм-аута), а хост, который чаще не отвечает, проход провалит.
const (
	pingAttempts = 3
	pingNeed     = 2
)

// checkByPingMajority — пинг с первой попытки или 2 из 3: попытки идут, пока исход не ясен.
// В отчёт — одна проверка: при успехе время удачной попытки, при провале — последней, с ошибкой
// и счётом попыток.
func checkByPingMajority(client *http.Client, targetURL string, timeout time.Duration) DownloadCheck {
	return majority(func() DownloadCheck { return checkByPing(client, targetURL, timeout) })
}

// majority — с первой попытки или 2 из 3 для любой короткой проверки (пинг, дата-центр Telegram).
func majority(once func() DownloadCheck) DownloadCheck {
	var ok, failed int
	var good, last DownloadCheck
	for i := 0; i < pingAttempts && ok < pingNeed && failed <= pingAttempts-pingNeed; i++ {
		last = once()
		if last.Success {
			if i == 0 {
				return last
			}
			ok++
			good = last
		} else {
			failed++
		}
	}
	if ok >= pingNeed {
		return good
	}
	last.Error = fmt.Sprintf("attempts %d/%d ok: %s", ok, ok+failed, last.Error)
	return last
}

func checkByPing(client *http.Client, targetURL string, timeout time.Duration) DownloadCheck {
	check := DownloadCheck{URL: targetURL}

	req, err := http.NewRequest("GET", targetURL, nil)
	if err != nil {
		check.Error = err.Error()
		return check
	}

	var ttfb time.Duration
	start := time.Now()
	trace := &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			ttfb = time.Since(start)
		},
	}
	req = req.WithContext(httptrace.WithClientTrace(context.Background(), trace))

	pingClient := &http.Client{
		Transport: client.Transport,
		Timeout:   timeout,
		// Как INCY: по перенаправлению не идём, ответ 3xx — уже ответ.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := pingClient.Do(req)
	check.TTFB = ttfb
	check.Total = time.Since(start)
	if err != nil {
		check.Error = err.Error()
		return check
	}
	resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		check.Error = fmt.Sprintf("HTTP status: %d", resp.StatusCode)
		return check
	}
	check.Success = true
	return check
}

// checkByTelegramDC — Telegram так, как его открывает приложение: первое сообщение входа MTProto
// (req_pq_multi) на дата-центр, успех — ответ resPQ с нашим nonce (так ответит только сервер
// Telegram). Сайт telegram.org и api.telegram.org (сервер ботов) приложение не использует:
// 12-12 через [LTE] #1 они отвечали дольше 3 с, а Telegram у пользователя работал.
// Транспорт — HTTP: POST /api. Часть URL после # — метка для отчёта (дашборд узнаёт Telegram
// по слову telegram), на сервер не уходит.
func checkByTelegramDC(client *http.Client, targetURL string, timeout time.Duration) DownloadCheck {
	check := DownloadCheck{URL: targetURL}

	nonce := make([]byte, 16)
	rand.Read(nonce)
	// auth_key_id = 0 (8 байт) | message_id = unixtime<<32 (8) | длина сообщения = 20 (4) |
	// req_pq_multi (4) | nonce (16)
	body := make([]byte, 40)
	binary.LittleEndian.PutUint64(body[8:], uint64(time.Now().Unix())<<32)
	binary.LittleEndian.PutUint32(body[16:], 20)
	binary.LittleEndian.PutUint32(body[20:], 0xbe7e8ef1)
	copy(body[24:], nonce)

	req, err := http.NewRequest("POST", targetURL, bytes.NewReader(body))
	if err != nil {
		check.Error = err.Error()
		return check
	}
	start := time.Now()
	resp, err := (&http.Client{Transport: client.Transport, Timeout: timeout}).Do(req)
	check.TTFB = time.Since(start)
	if err != nil {
		check.Total = check.TTFB
		check.Error = err.Error()
		return check
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	check.Total = time.Since(start)
	check.Bytes = int64(len(data))

	switch {
	case err != nil:
		check.Error = err.Error()
	case resp.StatusCode != http.StatusOK:
		check.Error = fmt.Sprintf("HTTP status: %d", resp.StatusCode)
	case len(data) < 40 || binary.LittleEndian.Uint32(data[20:]) != 0x05162463 || !bytes.Equal(data[24:40], nonce):
		check.Error = fmt.Sprintf("no resPQ with our nonce (%d bytes)", len(data))
	default:
		check.Success = true
	}
	return check
}

// UpdateProxies swaps in a new proxy set. Metrics are rendered from the current
// set at scrape time, so surviving proxies keep their last result (no blink to 0,
// the #148 regression) and removed proxies simply stop being emitted on the next
// scrape — no metric deletion needed. The caller should run an immediate check to
// populate the new proxies and may call PruneStaleResults to drop cached results
// for removed proxies.
func (pc *ProxyChecker) UpdateProxies(newProxies []*models.ProxyConfig) {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	pc.proxies = newProxies
}

// PruneStaleResults drops cached results for proxies no longer in the current set.
// This is memory hygiene only: stale results are never emitted (the snapshot
// iterates the current set), but pruning keeps the results map from growing across
// many subscription changes.
func (pc *ProxyChecker) PruneStaleResults() {
	pc.mu.RLock()
	currentKeys := make(map[proxyMetricLabels]struct{}, len(pc.proxies))
	for _, proxy := range pc.proxies {
		if proxy.StableID == "" {
			proxy.StableID = proxy.GenerateStableID()
		}
		currentKeys[proxyMetricKey(proxy)] = struct{}{}
	}
	pc.mu.RUnlock()

	pc.results.Range(func(key, _ interface{}) bool {
		if _, ok := currentKeys[key.(proxyMetricLabels)]; !ok {
			pc.results.Delete(key)
		}
		return true
	})
}

// MetricsSnapshot returns one ProxyMetric per current proxy that has a check
// result, attaching its custom metricsLabels. The metrics collector renders these
// at scrape time, so the exported series always match the current proxy set.
func (pc *ProxyChecker) MetricsSnapshot() []metrics.ProxyMetric {
	pc.mu.RLock()
	proxies := make([]*models.ProxyConfig, len(pc.proxies))
	copy(proxies, pc.proxies)
	pc.mu.RUnlock()

	out := make([]metrics.ProxyMetric, 0, len(proxies))
	for _, proxy := range proxies {
		if proxy.StableID == "" {
			proxy.StableID = proxy.GenerateStableID()
		}
		key := proxyMetricKey(proxy)
		v, ok := pc.results.Load(key)
		if !ok {
			// Not checked yet: no series until the first result, matching prior behavior.
			continue
		}
		r := v.(proxyResult)
		out = append(out, metrics.ProxyMetric{
			Protocol:     key.protocol,
			Address:      key.address,
			Name:         key.name,
			SubName:      key.subName,
			StableID:     key.stableID,
			GroupName:    key.groupName,
			CustomLabels: proxy.MetricsLabels,
			Online:       r.status,
			LatencyMs:    float64(r.latency.Milliseconds()),
		})
	}
	return out
}

func (pc *ProxyChecker) CheckAllProxies() {
	if _, err := pc.RefreshCurrentIP(); err != nil {
		logger.Warn("Error getting current IP: %v", err)
		// Методу ip без своего IP сравнивать не с чем. Остальным IP нужен только
		// для отчёта: проверки идут, а в отчёт не уходит старый IP.
		if pc.checkMethod == "ip" {
			return
		}
		pc.mu.Lock()
		pc.currentIP = ""
		pc.mu.Unlock()
	}

	pc.mu.RLock()
	proxiesToCheck := make([]*models.ProxyConfig, len(pc.proxies))
	copy(proxiesToCheck, pc.proxies)
	pc.mu.RUnlock()

	if !pc.selfCheckFirst(proxiesToCheck) {
		return
	}
	pc.checkOnce(proxiesToCheck)
	pc.setFit(pc.direct.results())
}

// CheckProxies — проверить только эти прокси (повтор непрошедших в проходе Lifetime).
func (pc *ProxyChecker) CheckProxies(proxies []*models.ProxyConfig) {
	pc.checkOnce(proxies)
}

// runBoundedChecks runs check(p) for every proxy concurrently. concurrency == 0
// keeps the original behavior (all at once); a positive value bounds how many run
// simultaneously via a semaphore, so large subscriptions don't open thousands of
// connections in one burst. Local socks ports are unchanged — each check still
// dials its own fixed port; this only throttles how many run at a time.
func runBoundedChecks(proxies []*models.ProxyConfig, concurrency int, check func(*models.ProxyConfig)) {
	var sem chan struct{}
	if concurrency > 0 {
		sem = make(chan struct{}, concurrency)
	}

	var wg sync.WaitGroup
	for _, proxy := range proxies {
		wg.Add(1)
		go func(p *models.ProxyConfig) {
			defer wg.Done()
			if sem != nil {
				sem <- struct{}{}
				defer func() { <-sem }()
			}
			check(p)
		}(proxy)
	}
	wg.Wait()
}

// GetProxyResultByStableID returns the latest check outcome for the proxy with the
// given stable_id: online status, latency, last-check time as a Unix timestamp in
// seconds (0 if never checked), and whether a result was found.
//
// Lookup is by the unique stable_id (and the full metric key it maps to), the same
// key /metrics uses — so proxies that share a display name are never confused. A
// previous name-based lookup returned the first same-named proxy's result, making
// /config/{id}, the dashboard and the JSON API disagree with /metrics (issue #172).
func (pc *ProxyChecker) GetProxyResultByStableID(stableID string) (bool, time.Duration, int64, bool) {
	pc.mu.RLock()
	var metricKey proxyMetricLabels
	found := false
	for _, proxy := range pc.proxies {
		if proxy.StableID == "" {
			proxy.StableID = proxy.GenerateStableID()
		}
		if proxy.StableID == stableID {
			metricKey = proxyMetricKey(proxy)
			found = true
			break
		}
	}
	pc.mu.RUnlock()

	if !found {
		return false, 0, 0, false
	}

	v, ok := pc.results.Load(metricKey)
	if !ok {
		return false, 0, 0, false
	}

	r := v.(proxyResult)
	var lastCheck int64
	if !r.lastCheck.IsZero() {
		lastCheck = r.lastCheck.Unix()
	}
	return r.status, r.latency, lastCheck, true
}

// GetDownloadChecksByStableID возвращает проверки скачиванием по каждому адресу
// из последнего результата прокси с данным stable_id. nil — прокси неизвестен,
// ещё не проверялся или проверялся методом ip/status.
func (pc *ProxyChecker) GetDownloadChecksByStableID(stableID string) []DownloadCheck {
	pc.mu.RLock()
	var metricKey proxyMetricLabels
	found := false
	for _, proxy := range pc.proxies {
		if proxy.StableID == "" {
			proxy.StableID = proxy.GenerateStableID()
		}
		if proxy.StableID == stableID {
			metricKey = proxyMetricKey(proxy)
			found = true
			break
		}
	}
	pc.mu.RUnlock()

	if !found {
		return nil
	}

	v, ok := pc.results.Load(metricKey)
	if !ok {
		return nil
	}
	return v.(proxyResult).checks
}

// GetExitIPByStableID — IP выхода в интернет через хост из последнего результата
// (у каскада — выходная нода); пусто — не узнали или метод не download.
func (pc *ProxyChecker) GetExitIPByStableID(stableID string) string {
	pc.mu.RLock()
	var metricKey proxyMetricLabels
	found := false
	for _, proxy := range pc.proxies {
		if proxy.StableID == "" {
			proxy.StableID = proxy.GenerateStableID()
		}
		if proxy.StableID == stableID {
			metricKey = proxyMetricKey(proxy)
			found = true
			break
		}
	}
	pc.mu.RUnlock()

	if !found {
		return ""
	}
	v, ok := pc.results.Load(metricKey)
	if !ok {
		return ""
	}
	return v.(proxyResult).exitIP
}

func (pc *ProxyChecker) GetProxyByStableID(stableID string) (*models.ProxyConfig, bool) {
	pc.mu.RLock()
	defer pc.mu.RUnlock()
	for _, proxy := range pc.proxies {
		if proxy.StableID == "" {
			proxy.StableID = proxy.GenerateStableID()
		}

		if proxy.StableID == stableID {
			return proxy, true
		}
	}
	return nil, false
}

func (pc *ProxyChecker) GetProxies() []*models.ProxyConfig {
	pc.mu.RLock()
	defer pc.mu.RUnlock()
	result := make([]*models.ProxyConfig, len(pc.proxies))
	copy(result, pc.proxies)
	return result
}
