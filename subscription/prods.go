package subscription

import (
	"net/url"
	"regexp"
	"sync"

	"xray-checker/models"
)

// Одна точка проверяет несколько продов: SUBSCRIPTION_URL=npvpn=https://…,other=https://…
// Прод у хоста — от его подписки, отчёт каждого прода уходит на свой адрес (reporter/prods.go).
// Без имени прода — как раньше: прод из REPORT_URL.
var prodSource = regexp.MustCompile(`^([A-Za-z0-9_-]+)=(https?://.+|file://.+)$`)

// SplitProd — имя прода и сама ссылка; имени нет — прод пустой.
func SplitProd(source string) (prod, link string) {
	if m := prodSource.FindStringSubmatch(source); m != nil {
		return m[1], m[2]
	}
	return "", source
}

// lastGood — последний удачный список каждой подписки. Подписок несколько и одна не отдалась — берём
// его: без этого все хосты её прода разом пропали бы с дашборда. С одной подпиской то же делает
// refreshSubscription (оставляет прошлый список целиком).
var lastGood = struct {
	sync.Mutex
	configs map[string][]*models.ProxyConfig
}{configs: map[string][]*models.ProxyConfig{}}

func remember(source string, configs []*models.ProxyConfig) {
	lastGood.Lock()
	defer lastGood.Unlock()
	lastGood.configs[source] = configs
}

func recall(source string) []*models.ProxyConfig {
	lastGood.Lock()
	defer lastGood.Unlock()
	return lastGood.configs[source]
}

// linkHost — подписка в логе: только домен, сама ссылка — секрет.
func linkHost(link string) string {
	if u, err := url.Parse(link); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return "subscription"
}
