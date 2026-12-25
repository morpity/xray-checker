package checker

import (
	"crypto/tls"
	"crypto/x509"
	_ "embed"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// Хост РФ: выход в интернет в России, люди берут его ради российских сайтов. Поэтому вместо Telegram (в РФ
// заблокирован) через него проверяются Госуслуги и Т-Банк, а YouTube только показываем: провал хост не роняет.

// ruName — то же правило, что xray_is_ru в ext-grafana (xray_states.sql): менять вместе.
var ruName = regexp.MustCompile(`(?i)🇷🇺|(^|[^\p{L}])(рф|россия|rf|russia)([^\p{L}]|$)`)

// IsRU — хост РФ: в имени флаг 🇷🇺 или слово РФ / Россия / RF / Russia.
func IsRU(name string) bool { return ruName.MatchString(name) }

// ruMinSize — Госуслуги отдают адресам дата-центров короткую страницу, около 9 КБ: общий порог (17 000) она не проходит.
const ruMinSize = 5000

// russianRootCA — корневой сертификат Минцифры (gu-st.ru/content/lending/russian_trusted_root_ca_pem.crt, до 2032):
// на нём сайт Т-Банка, а системные хранилища его не знают. Доверяем ему только для tbank.ru (siteClient).
//
//go:embed russian_trusted_root_ca.pem
var russianRootCA []byte

// SetRU — сайты, которые дополнительно качаются через хосты РФ. Пусто — хосты РФ проверяются как все.
func (pc *ProxyChecker) SetRU(urls []string) { pc.ruURL = nonEmpty(urls) }

// ru — проверять ли хост как хост РФ.
func (pc *ProxyChecker) ru(name string) bool { return len(pc.ruURL) > 0 && IsRU(name) }

// siteClient — чем качать сайт через хост: для tbank.ru — тот же транспорт, но с сертификатом Минцифры.
func siteClient(client *http.Client, site string) *http.Client {
	base, ok := client.Transport.(*http.Transport)
	u, err := url.Parse(site)
	if !ok || err != nil || (u.Hostname() != "tbank.ru" && !strings.HasSuffix(u.Hostname(), ".tbank.ru")) {
		return client
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	roots.AppendCertsFromPEM(russianRootCA)
	t := base.Clone()
	t.TLSClientConfig = &tls.Config{RootCAs: roots}
	t.ForceAttemptHTTP2 = true // свой TLSClientConfig выключает HTTP/2, а с ним и окно siteWindow
	return &http.Client{Transport: t}
}
