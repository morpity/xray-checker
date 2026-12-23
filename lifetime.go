package main

// Проход Lifetime — данные для дашборда Xray Config Lifetime (ext-grafana docs/xray-config-lifetime.md):
// сколько живёт каждая комбинация «конфиг + домен + вход -> выход». Основные проверки (Node Checks,
// алерты) не трогает: свой xray на своих портах, свой планировщик, свой отчёт /xray-lifetime/report.
// Раз в LIFETIME_CHECK_INTERVAL (2 часа) — только чужие подписки (FOREIGN_SUBSCRIPTION_URL, прод FOREIGN_PROD):
// через конфиг YouTube (LIFETIME_CHECK_URL), пока не придёт lifetimeMinSize байт, и выходной IP;
// до lifetimeAttempts попыток: жив, если прошла хоть одна. YouTube с точки напрямую закрыт (ingest считает
// проход, только если точка рабочая) — дошли байты, значит конфиг работает.
// Свои конфиги здесь не проверяются: их жизнь — из основных проверок (SendOwnLifetimeReport в main.go).
// Домен входа: на каждый проход — следующий его IP по кругу, подставлен в адрес; SNI и Host — домен.
// Так у каждой проверки известен точный вход, а трафик тот же (одна проверка на конфиг).

import (
	"context"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"

	"xray-checker/checker"
	"xray-checker/config"
	"xray-checker/logger"
	"xray-checker/models"
	"xray-checker/reporter"
	"xray-checker/subscription"
	"xray-checker/xray"

	"github.com/go-co-op/gocron"
)

const lifetimeConfigFile = "xray_lifetime.json"

// lifetimeAttempts — попыток за проход: сначала все, потом только непрошедшие. Паузы растут
// (lifetimeRetryGap, потом вдвое больше): короткий сбой сети точки или хостера не валит все попытки разом.
const (
	lifetimeAttempts = 3
	lifetimeRetryGap = 2 * time.Minute
	// lifetimeMinSize — столько байт YouTube через конфиг, и он жив: скачивание обрывается на пороге,
	// ~20 КБ на конфиг за проход (как PROXY_LTE_SITE_MIN_SIZE у LTE).
	lifetimeMinSize = 20000
)

// clientUA — запасной запрос подписки как свежий Happ: star1905 и x3d-vpn пускают только Happ/INCY
// свежих версий; с лимитом устройств HWID checker'а должен занять своё место
const clientUA = "Happ/3.7.0"

// lifetimeSource — одна подписка прохода и прод её записей.
type lifetimeSource struct {
	url  string
	prod string
}

// startLifetime запускает проход Lifetime фоном. LIFETIME_ENABLED=false — ничего не делает.
func startLifetime(version string, unfit func() bool) {
	if !config.CLIConfig.Lifetime.Enabled {
		return
	}
	reportURL := reporter.LifetimeReportURL(config.CLIConfig.Report.URL)
	ownProd := reporter.ReportProd(config.CLIConfig.Report.URL)
	if reportURL == "" || ownProd == "" {
		logger.Error("Lifetime: REPORT_URL is not .../xray-probe/<prod>/report — lifetime disabled")
		return
	}
	var sources []lifetimeSource
	for _, u := range nonEmptyURLs(config.CLIConfig.Foreign.URLs) {
		sources = append(sources, lifetimeSource{url: u, prod: config.CLIConfig.Foreign.Prod})
	}

	l := &lifetime{
		sources:   sources,
		reportURL: reportURL,
		version:   version,
		last:      map[string][]*models.ProxyConfig{},
		turn:      map[string]int{},
		resolve:   resolveV4,
		unfit:     unfit,
	}
	l.runner = xray.NewRunner(lifetimeConfigFile)
	l.checker = checker.NewProxyChecker(
		nil,
		config.CLIConfig.Lifetime.StartPort,
		config.CLIConfig.Proxy.IpCheckUrl,
		config.CLIConfig.Proxy.Timeout,
		config.CLIConfig.Proxy.StatusCheckUrl,
		[]string{config.CLIConfig.Lifetime.CheckURL},
		config.CLIConfig.Proxy.DownloadTimeout,
		lifetimeMinSize,
		nil, // прямых проверок нет: рабочая ли точка, ingest берёт из её основных проходов
		0,
		"download", // download — чтобы узнать выходной IP
		config.CLIConfig.Proxy.CheckConcurrency,
	)
	l.checker.SetPing(nil, 0)
	l.checker.SetTelegramDC("")
	l.checker.SetIPCheckFallback(config.CLIConfig.Proxy.IpCheckFallbackUrl)

	if len(sources) == 0 {
		logger.Info("Lifetime: no FOREIGN_SUBSCRIPTION_URL — only own configs, from the main checks")
		return
	}
	logger.Info("Lifetime: %d subscriptions, every %ds, report to %s",
		len(sources), config.CLIConfig.Lifetime.CheckInterval, reportURL)

	s := gocron.NewScheduler(time.UTC)
	s.Every(config.CLIConfig.Lifetime.CheckInterval).Seconds().SingletonMode().Do(l.iteration)
	s.StartAsync()
}

type lifetime struct {
	sources   []lifetimeSource
	reportURL string
	version   string
	runner    *xray.Runner
	checker   *checker.ProxyChecker
	configs   []*models.ProxyConfig
	last      map[string][]*models.ProxyConfig // последний удачный список каждой подписки
	skipped   []string                         // подписки прохода: не отдались и подменить нечем
	turn      map[string]int                   // домен -> номер прохода: какой его IP брать
	resolve   func(string) []string            // домен -> его IPv4 (тесты подменяют)
	unfit     func() bool                      // точка негодная (checker/fit.go): ingest такой проход не считает
}

func (l *lifetime) iteration() {
	if l.unfit != nil && l.unfit() {
		logger.Warn("Lifetime, check skipped: probe is unfit")
		return
	}
	if err := l.refresh(); err != nil {
		logger.Error("Lifetime, check skipped: %v", err)
		return
	}
	logger.Info("Lifetime check: %d proxies", len(l.configs))
	l.checker.CheckAllProxies()
	for try := 2; try <= lifetimeAttempts; try++ {
		failed := l.failed()
		if len(failed) == 0 {
			break
		}
		time.Sleep(lifetimeRetryGap << (try - 2)) // 2 мин, 4 мин
		logger.Info("Lifetime check, attempt %d/%d: %d failed proxies", try, lifetimeAttempts, len(failed))
		l.checker.CheckProxies(failed)
	}
	if err := reporter.SendLifetimeReport(l.checker, l.configs, l.skipped, l.version, l.reportURL); err != nil {
		logger.Error("Lifetime report failed: %v", err)
	}
}

// failed — конфиги, не прошедшие последнюю проверку.
func (l *lifetime) failed() []*models.ProxyConfig {
	var out []*models.ProxyConfig
	for _, c := range l.configs {
		if ok, _, _, _ := l.checker.GetProxyResultByStableID(c.StableID); !ok {
			out = append(out, c)
		}
	}
	return out
}

// refresh — скачать все подписки, у доменов подставить следующий IP, пересобрать свой xray.
// Подписка не отдалась (сеть, заглушка «Приложение не поддерживается») — берём её последний удачный
// список: ingest считает «нет в прогоне» за пропажу, а это не пропажа. Ни разу не отдалась (после
// перезапуска список в памяти пуст) — не участвует и идёт в отчёт как пропущенная: ingest не считает
// пропуском отсутствие её конфигов.
func (l *lifetime) refresh() error {
	var all []*models.ProxyConfig
	l.skipped = nil
	for _, src := range l.sources {
		configs, _, err := subscription.ReadFromSource(src.url)
		if err != nil {
			// заголовки приложения не прошли — как свежий клиент
			if c2, _, err2 := subscription.ReadFromSourceAsClient(src.url, clientUA); err2 == nil {
				configs, err = c2, nil
			}
		}
		if err != nil {
			if prev, ok := l.last[src.url]; ok {
				logger.Warn("Lifetime subscription %s: %v — using previous %d proxies", host(src.url), err, len(prev))
				all = append(all, prev...)
			} else {
				logger.Warn("Lifetime subscription %s: %v — skipped", host(src.url), err)
				l.skipped = append(l.skipped, host(src.url))
			}
			continue
		}
		for _, c := range configs {
			c.SubName = host(src.url)
			c.SubURL = src.url
			c.Prod = src.prod
		}
		l.last[src.url] = configs
		all = append(all, configs...)
	}
	if len(all) == 0 {
		return lifetimeError("lifetime subscriptions are empty")
	}

	all = l.pinDomains(all)
	if len(l.configs) > 0 && xray.IsConfigsEqual(l.configs, all) {
		return nil
	}
	xray.PrepareProxyConfigs(all)
	valid, err := xray.NewConfigGenerator().GenerateValidatedConfig(
		all, config.CLIConfig.Lifetime.StartPort, lifetimeConfigFile, config.CLIConfig.Xray.LogLevel)
	if err != nil {
		return err
	}
	if err := l.runner.Stop(); err != nil {
		return err
	}
	if err := l.runner.Start(); err != nil {
		return err
	}
	l.checker.UpdateProxies(valid)
	l.checker.PruneStaleResults()
	l.configs = valid
	logger.Info("Lifetime configuration updated: %d proxies", len(valid))
	return nil
}

// pinDomains — копии конфигов, где вход-домен заменён одним его IPv4: на каждый проход следующим
// по кругу (IP отсортированы). SNI и Host, если пустые, — домен: иначе TLS и ws пошли бы на IP.
// Домен не резолвится — конфиг как есть (вход неизвестен, xray резолвит сам).
func (l *lifetime) pinDomains(configs []*models.ProxyConfig) []*models.ProxyConfig {
	ips := map[string][]string{}
	out := make([]*models.ProxyConfig, 0, len(configs))
	for _, c := range configs {
		clone := *c
		if net.ParseIP(c.Server) != nil || c.Server == "" {
			out = append(out, &clone)
			continue
		}
		list, ok := ips[c.Server]
		if !ok {
			list = l.resolve(c.Server)
			ips[c.Server] = list
		}
		if len(list) == 0 {
			logger.Warn("Lifetime: domain %s does not resolve — left as is", c.Server)
			out = append(out, &clone)
			continue
		}
		clone.EntryDomain = c.Server
		clone.Server = list[l.turn[c.Server]%len(list)]
		if clone.SNI == "" && (clone.Security == "tls" || clone.Security == "reality") {
			clone.SNI = c.Server
		}
		if clone.Host == "" && (clone.Type == "ws" || clone.Type == "xhttp" || clone.Type == "httpupgrade") {
			clone.Host = c.Server
		}
		out = append(out, &clone)
	}
	for d := range ips {
		l.turn[d]++
	}
	return out
}

func resolveV4(domain string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
	if err != nil {
		return nil
	}
	var out []string
	for _, a := range addrs {
		if v4 := a.IP.To4(); v4 != nil {
			out = append(out, v4.String())
		}
	}
	sort.Strings(out)
	return out
}

type lifetimeError string

func (e lifetimeError) Error() string { return string(e) }

// host — домен подписки; не разобрали — как есть.
func host(raw string) string {
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return raw
}

func nonEmptyURLs(urls []string) []string {
	var out []string
	for _, u := range urls {
		if u = strings.TrimSpace(u); u != "" {
			out = append(out, u)
		}
	}
	return out
}
