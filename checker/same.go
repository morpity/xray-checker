package checker

import (
	"strings"

	"xray-checker/models"
)

// Один и тот же конфиг в подписке бывает под несколькими именами (или в двух подписках сразу). Качать через него
// дважды — лишний трафик, и строки расходились: сервер один, а проверки попали в разные секунды. Поэтому
// проверяется первый, остальные получают его результат: в отчёте и алертах они остаются все.

// checkOnce — проверить хосты, одинаковые (models.SameKey) — один раз на всех.
func (pc *ProxyChecker) checkOnce(proxies []*models.ProxyConfig) {
	first, twins := groupSame(proxies, pc.lte.match)
	runBoundedChecks(first, pc.checkConcurrency, func(p *models.ProxyConfig) {
		pc.checkProxyInternal(p)
		pc.shareResult(p, twins[p])
	})
}

// groupSame — кого проверять и кому отдать его результат. Если дорогой (LTE) по имени только один из
// одинаковых, проверяется он — по своему редкому расписанию: сервер у них один, и трафик тот же.
func groupSame(proxies []*models.ProxyConfig, lteMatch string) ([]*models.ProxyConfig, map[*models.ProxyConfig][]*models.ProxyConfig) {
	var order []string
	groups := map[string][]*models.ProxyConfig{}
	var alone []*models.ProxyConfig
	for _, p := range proxies {
		key := p.SameKey()
		if key == "" {
			alone = append(alone, p)
			continue
		}
		if IsRU(p.Name) { // у хоста РФ другие проверки (ru.go): с нерусским именем того же сервера не делится
			key += " ru"
		}
		if groups[key] == nil {
			order = append(order, key)
		}
		if g := groups[key]; len(g) > 0 && lteMatch != "" && strings.Contains(p.Name, lteMatch) && !strings.Contains(g[0].Name, lteMatch) {
			groups[key] = append([]*models.ProxyConfig{p}, g...)
			continue
		}
		groups[key] = append(groups[key], p)
	}
	first := alone
	twins := map[*models.ProxyConfig][]*models.ProxyConfig{}
	for _, key := range order {
		g := groups[key]
		first = append(first, g[0])
		twins[g[0]] = g[1:]
	}
	return first, twins
}

// shareResult — результат from каждому из twins. Прямые проверки не копируем: они про точку, у каждого прода
// свои первые хосты (directRounds.take).
func (pc *ProxyChecker) shareResult(from *models.ProxyConfig, twins []*models.ProxyConfig) {
	v, ok := pc.results.Load(proxyMetricKey(from))
	if !ok {
		return
	}
	for _, p := range twins {
		if p.StableID == "" {
			p.StableID = p.GenerateStableID()
		}
		r := v.(proxyResult)
		r.checks = withoutDirect(r.checks)
		if round := pc.direct.take(p.Prod); round != nil {
			r.checks = append(r.checks, round()...)
		}
		pc.results.Store(proxyMetricKey(p), r)
	}
}
