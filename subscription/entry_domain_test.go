package subscription

import (
	"net"
	"testing"

	"xray-checker/models"
)

// Ловит: при раскрытии домена в IP теряется сам домен — записи Lifetime своих конфигов
// («домен → IP входа → выход») пишутся как вход сразу по IP, и домены не сравнить.
func TestResolveKeepsEntryDomain(t *testing.T) {
	out, err := ResolveDomainsForConfigs([]*models.ProxyConfig{
		{Protocol: "vless", Server: "localhost", Port: 443, Name: "d"},
		{Protocol: "vless", Server: "192.0.2.1", Port: 443, Name: "ip"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range out {
		switch {
		case c.Name == "ip":
			if c.EntryDomain != "" {
				t.Errorf("вход сразу IP: EntryDomain %q, ждали пусто", c.EntryDomain)
			}
		case net.ParseIP(c.Server) == nil:
			t.Skipf("localhost не резолвится на этой машине")
		default:
			if c.EntryDomain != "localhost" {
				t.Errorf("%s: EntryDomain %q, ждали localhost", c.Server, c.EntryDomain)
			}
		}
	}
}
