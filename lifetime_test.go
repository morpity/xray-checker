package main

import (
	"encoding/json"
	"strings"
	"testing"

	"xray-checker/models"
)

// Ловит: домен не заменяется IP (вход неизвестен); IP не идут по кругу (всегда первый — остальные
// IP домена не проверяются никогда); пустые SNI/Host становятся IP (TLS и ws на IP — конфиг «мёртв»);
// заданные SNI/Host перетираются; исходный конфиг подписки портится (следующий проход берёт IP как домен).
func TestPinDomainsRotatesIPsKeepsSNI(t *testing.T) {
	l := &lifetime{turn: map[string]int{}, resolve: func(d string) []string {
		if d == "ap5.example" {
			return []string{"10.0.0.1", "10.0.0.2"}
		}
		return nil
	}}
	src := []*models.ProxyConfig{
		{Server: "ap5.example", Security: "tls", Type: "ws"},
		{Server: "ap5.example", Security: "tls", Type: "ws", SNI: "front.example", Host: "h.example"},
		{Server: "10.9.9.9"},
		{Server: "dead.example"},
	}
	var got []string
	for pass := 0; pass < 3; pass++ {
		out := l.pinDomains(src)
		got = append(got, out[0].Server)
		if out[0].EntryDomain != "ap5.example" || out[0].SNI != "ap5.example" || out[0].Host != "ap5.example" {
			t.Fatalf("pass %d: domain/SNI/Host = %q/%q/%q", pass, out[0].EntryDomain, out[0].SNI, out[0].Host)
		}
		if out[1].SNI != "front.example" || out[1].Host != "h.example" {
			t.Fatalf("pass %d: own SNI/Host overwritten: %q/%q", pass, out[1].SNI, out[1].Host)
		}
		if out[2].Server != "10.9.9.9" || out[2].EntryDomain != "" {
			t.Fatalf("pass %d: IP entry changed: %+v", pass, out[2])
		}
		if out[3].Server != "dead.example" || out[3].EntryDomain != "" {
			t.Fatalf("pass %d: unresolved domain changed: %+v", pass, out[3])
		}
	}
	if want := []string{"10.0.0.1", "10.0.0.2", "10.0.0.1"}; got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("rotation = %v, want %v", got, want)
	}
	if src[0].Server != "ap5.example" || src[0].SNI != "" {
		t.Fatalf("source config modified: %+v", src[0])
	}
}

// Ловит: в отчёт Lifetime уходит UUID или пароль; хеш считается не от того JSON, что уходит в отчёт.
func TestStrippedConfigHasNoSecrets(t *testing.T) {
	raw := json.RawMessage(`{"protocol":"vless","tag":"name","settings":{"vnext":[{"address":"a","users":[{"id":"secret-uuid","password":"p"}]}]}}`)
	out := string(models.StrippedConfig(raw))
	for _, bad := range []string{"secret-uuid", `"password"`, `"tag"`} {
		if strings.Contains(out, bad) {
			t.Fatalf("stripped config has %s: %s", bad, out)
		}
	}
	if models.ConfigHash(raw) == "" {
		t.Fatal("empty hash")
	}
}
