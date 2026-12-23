package subscription

import (
	"fmt"
	"net"
	"slices"
	"sort"
	"strings"
	"sync"
	"xray-checker/config"
	"xray-checker/logger"
	"xray-checker/models"
	"xray-checker/xray"
)

var (
	subscriptionName string
	subNameMu        sync.RWMutex
)

func GetSubscriptionName() string {
	subNameMu.RLock()
	defer subNameMu.RUnlock()
	return subscriptionName
}

func SetSubscriptionName(name string) {
	subNameMu.Lock()
	defer subNameMu.Unlock()
	subscriptionName = name
}

type subscriptionResult struct {
	URL     string
	Name    string
	Configs []*models.ProxyConfig
	Error   error
}

func InitializeConfiguration(configFile string, version string) (*[]*models.ProxyConfig, error) {
	configs, err := ReadFromMultipleSources(config.CLIConfig.Subscription.URLs)
	if err != nil {
		return nil, err
	}

	proxyConfigs := configs

	if config.CLIConfig.Proxy.ResolveDomains {
		proxyConfigs, err = ResolveDomainsForConfigs(configs)
		if err != nil {
			return nil, err
		}
	}

	xray.PrepareProxyConfigs(proxyConfigs)

	configGenerator := xray.NewConfigGenerator()
	validProxies, err := configGenerator.GenerateValidatedConfig(
		proxyConfigs,
		config.CLIConfig.Xray.StartPort,
		configFile,
		config.CLIConfig.Xray.LogLevel,
	)
	if err != nil {
		return nil, err
	}
	proxyConfigs = validProxies

	return &proxyConfigs, nil
}

func ReadFromMultipleSources(urls []string) ([]*models.ProxyConfig, error) {
	if len(urls) == 0 {
		return nil, fmt.Errorf("no subscription URLs provided")
	}

	if len(urls) == 1 {
		prod, link := SplitProd(urls[0])
		configs, name, err := ReadFromSource(link)
		if err != nil {
			return nil, err
		}
		for _, cfg := range configs {
			cfg.SubName, cfg.SubURL, cfg.Prod = name, link, prod
		}
		if name != "" {
			SetSubscriptionName(name)
		}
		return configs, nil
	}

	logger.Debug("Fetching %d subscriptions in parallel", len(urls))

	resultMap := make(map[string]subscriptionResult)
	var resultMu sync.Mutex

	var wg sync.WaitGroup
	for _, url := range urls {
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			prod, link := SplitProd(u)
			configs, name, err := ReadFromSource(link)
			for _, cfg := range configs {
				cfg.SubName, cfg.SubURL, cfg.Prod = name, link, prod
			}
			resultMu.Lock()
			resultMap[u] = subscriptionResult{
				URL:     u,
				Name:    name,
				Configs: configs,
				Error:   err,
			}
			resultMu.Unlock()
		}(url)
	}

	wg.Wait()

	var allConfigs []*models.ProxyConfig
	var errors []error
	var firstName string
	successCount := 0

	for _, url := range urls {
		result := resultMap[url]
		if result.Error != nil {
			prod, link := SplitProd(result.URL)
			prev := recall(url)
			logger.Warn("Failed to fetch subscription %s %s: %v — using previous %d proxies", prod, linkHost(link), result.Error, len(prev))
			errors = append(errors, fmt.Errorf("%s: %v", linkHost(link), result.Error))
			allConfigs = append(allConfigs, prev...)
			continue
		}
		logger.Debug("Fetched %d proxies (name: %s)", len(result.Configs), result.Name)
		remember(url, result.Configs)
		allConfigs = append(allConfigs, result.Configs...)
		if firstName == "" && result.Name != "" {
			firstName = result.Name
		}
		successCount++
	}

	if successCount == 0 {
		return nil, fmt.Errorf("failed to fetch any subscription: %v", errors)
	}

	if firstName != "" {
		SetSubscriptionName(firstName)
	}

	for i := range allConfigs {
		allConfigs[i].Index = i
	}

	logger.Debug("Total: %d proxies from %d/%d subscriptions", len(allConfigs), successCount, len(urls))
	return allConfigs, nil
}

// stubMark — стрелка в имени: строка-заголовок в списке клиента («⬇ Дополнительно ⬇»), а не хост.
// Адреса у неё нет, проверять нечего.
const stubMark = "⬇"

func withoutStubs(configs []*models.ProxyConfig) []*models.ProxyConfig {
	return slices.DeleteFunc(configs, func(c *models.ProxyConfig) bool { return strings.Contains(c.Name, stubMark) })
}

func ReadFromSource(source string) ([]*models.ProxyConfig, string, error) {
	parser := NewParser()
	result, err := parser.Parse(source)
	if err != nil {
		return nil, "", err
	}
	return withoutStubs(result.Configs), result.Name, nil
}

// ReadFromSourceAsClient — как ReadFromSource, но с userAgent и HWID checker'а. Для чужих подписок,
// которые на заголовки по умолчанию отдают заглушку «Приложение не поддерживается».
func ReadFromSourceAsClient(source, userAgent string) ([]*models.ProxyConfig, string, error) {
	result, err := (&Parser{clientUA: userAgent}).Parse(source)
	if err != nil {
		return nil, "", err
	}
	return withoutStubs(result.Configs), result.Name, nil
}

var lookupIP = net.LookupIP

// ResolveDomainsForConfigs раскрывает домены в IP: на каждый адрес — своя проверка. IPv6-адреса — только
// если у точки есть IPv6 (ipv6.go). Имя от этого не зависит: IPv4 — как в подписке, IPv6 — с пометкой
// « IPv6», иначе один хост с разных точек был бы на дашборде разными строками.
func ResolveDomainsForConfigs(configs []*models.ProxyConfig) ([]*models.ProxyConfig, error) {
	hasIPv6 := refreshIPv6()
	var out []*models.ProxyConfig
	for _, cfg := range configs {
		if ip := net.ParseIP(cfg.Server); ip != nil {
			if ip.To4() == nil && !hasIPv6 {
				logger.Warn("Skipping %s: IPv6 only, no IPv6 at this probe", cfg.Name)
				continue
			}
			out = append(out, cfg)
			continue
		}

		ips, err := lookupIP(cfg.Server)
		if err != nil || len(ips) == 0 {
			logger.Warn("Failed to resolve domain %s: %v", cfg.Server, err)
			out = append(out, cfg)
			continue
		}

		var v4, v6 []*models.ProxyConfig
		for _, ip := range ips {
			clone := *cfg
			clone.Server = ip.String()
			clone.EntryDomain = cfg.Server // домен входа — для записей Lifetime (reporter/lifetime.go)
			clone.StableID = clone.GenerateStableID()
			if ip.To4() != nil {
				v4 = append(v4, &clone)
			} else {
				v6 = append(v6, &clone)
			}
		}

		out = append(out, numbered(v4, cfg.Name)...)
		if hasIPv6 {
			out = append(out, numbered(v6, cfg.Name+" IPv6")...)
		} else if len(v4) == 0 {
			logger.Warn("Skipping %s: %s has IPv6 only, no IPv6 at this probe", cfg.Name, cfg.Server)
		}
	}
	return out, nil
}

// numbered — имена адресам одного домена: один адрес — name, несколько — «name #1», «name #2».
// Порядок по StableID: DNS отдаёт адреса каждый раз в разном порядке.
func numbered(list []*models.ProxyConfig, name string) []*models.ProxyConfig {
	sort.Slice(list, func(i, j int) bool { return list[i].StableID < list[j].StableID })
	for i, c := range list {
		c.Name = name
		if len(list) > 1 {
			c.Name = fmt.Sprintf("%s #%d", name, i+1)
		}
	}
	return list
}
