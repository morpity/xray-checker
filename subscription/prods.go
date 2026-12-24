package subscription

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"xray-checker/models"
)

// Одна точка проверяет несколько продов: SUBSCRIPTION_URL=npvpn=https://…,other=https://…
// Прод у хоста — от его подписки, отчёт каждого прода уходит на свой адрес (reporter/prods.go).
// Без имени прода — как раньше: прод из REPORT_URL.
var prodSource = regexp.MustCompile(`^([A-Za-z0-9_-]+)=(https?://.+|file://.+)$`)

// SplitProd — имя прода и сама ссылка; имени нет — прод пустой. Пробелы по краям («…, other=…») не в счёт.
func SplitProd(source string) (prod, link string) {
	source = strings.TrimSpace(source)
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

// recall — копии: сами хосты checker сейчас проверяет, а у списка меняются номера (Index — порт xray).
func recall(source string) []*models.ProxyConfig {
	lastGood.Lock()
	defer lastGood.Unlock()
	var out []*models.ProxyConfig
	for _, p := range lastGood.configs[source] {
		c := *p
		out = append(out, &c)
	}
	return out
}

// withoutLink — ошибка запроса без адреса: Go вписывает в неё ссылку целиком, а ссылка подписки — секрет.
func withoutLink(err error) error {
	var u *url.Error
	if errors.As(err, &u) {
		return u.Err
	}
	return err
}

// linkHost — подписка в логе: только домен, сама ссылка — секрет.
func linkHost(link string) string {
	if u, err := url.Parse(link); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	return "subscription"
}
