package subscription

import (
	"errors"
	"net"
	"slices"
	"sync/atomic"
	"testing"

	"xray-checker/models"
)

// fakeNet — точка с IPv6 или без и DNS без сети; состояние IPv6 — как у только что запущенного checker'а.
func fakeNet(t *testing.T, ipv6 *atomic.Bool, dns map[string][]string) {
	t.Helper()
	dial, lookup := dialIPv6, lookupIP
	reset := func() { ipv6State.known, ipv6State.has, ipv6State.fails = false, false, 0 }
	reset()
	t.Cleanup(func() { dialIPv6, lookupIP = dial, lookup; reset() })
	dialIPv6 = func(string) error {
		if ipv6.Load() {
			return nil
		}
		return errors.New("network is unreachable")
	}
	lookupIP = func(host string) ([]net.IP, error) {
		var out []net.IP
		for _, s := range dns[host] {
			out = append(out, net.ParseIP(s))
		}
		return out, nil
	}
}

func resolvedNames(t *testing.T, configs ...*models.ProxyConfig) []string {
	t.Helper()
	out, err := ResolveDomainsForConfigs(configs)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range out {
		names = append(names, c.Name+" "+c.Server)
	}
	return names
}

func lte(server string) *models.ProxyConfig {
	return &models.ProxyConfig{Protocol: "vless", Server: server, Port: 443, Name: "[LTE] #3"}
}

// Ловит: точка без IPv6 проверяет IPv6-адрес хоста — вечно красная строка и ложный алерт (23-12);
// имя IPv4-адреса зависит от того, есть ли у точки IPv6 — один хост на дашборде несколькими строками.
func TestResolveIPv6OnlyWhenProbeHasIt(t *testing.T) {
	var has atomic.Bool
	fakeNet(t, &has, map[string][]string{"both.test": {"2001:db8::1", "192.0.2.1"}, "v6.test": {"2001:db8::2"}})

	got := resolvedNames(t, lte("both.test"), lte("v6.test"), lte("2001:db8::3"), lte("192.0.2.9"))
	if want := []string{"[LTE] #3 192.0.2.1", "[LTE] #3 192.0.2.9"}; !slices.Equal(got, want) {
		t.Errorf("точка без IPv6: %q, ждали %q", got, want)
	}
	if v := HasIPv6(); v == nil || *v {
		t.Errorf("HasIPv6 = %v, ждали false", v)
	}

	has.Store(true)
	got = resolvedNames(t, lte("both.test"), lte("v6.test"), lte("2001:db8::3"))
	want := []string{"[LTE] #3 192.0.2.1", "[LTE] #3 IPv6 2001:db8::1", "[LTE] #3 IPv6 2001:db8::2", "[LTE] #3 2001:db8::3"}
	if !slices.Equal(got, want) {
		t.Errorf("точка с IPv6: %q, ждали %q", got, want)
	}
	if v := HasIPv6(); v == nil || !*v {
		t.Errorf("HasIPv6 = %v, ждали true", v)
	}
}

// Ловит: одна неудача проверки IPv6 убирает хосты на проход (перезапуск xray и дыра на дашборде);
// IPv6 пропал совсем, а точка всё проверяет по нему.
func TestIPv6LostOnlyAfterTwoFailures(t *testing.T) {
	var has atomic.Bool
	has.Store(true)
	fakeNet(t, &has, nil)
	for i, step := range []struct{ net, want bool }{{true, true}, {false, true}, {true, true}, {false, true}, {false, false}, {true, true}} {
		has.Store(step.net)
		if got := refreshIPv6(); got != step.want {
			t.Errorf("проход %d: IPv6 = %t, ждали %t", i, got, step.want)
		}
	}
}

// Ловит: у домена с несколькими IPv4 пропала нумерация или она зависит от порядка ответа DNS.
func TestResolveNumbersSeveralIPv4(t *testing.T) {
	var has atomic.Bool
	dns := map[string][]string{"many.test": {"192.0.2.1", "192.0.2.2"}}
	fakeNet(t, &has, dns)
	first := resolvedNames(t, lte("many.test"))
	dns["many.test"] = []string{"192.0.2.2", "192.0.2.1"}
	if second := resolvedNames(t, lte("many.test")); len(first) != 2 || first[0][:11] != "[LTE] #3 #1" || !slices.Equal(first, second) {
		t.Errorf("имена %q и %q, ждали одинаковые «#1», «#2»", first, second)
	}
}
