package models

import (
	"encoding/json"
	"strings"
	"testing"
)

const vlessOut = `{"tag":"proxy","protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":443,
"users":[{"id":"11111111-1111-1111-1111-111111111111","email":"a@x","encryption":"none",
"flow":"xtls-rprx-vision"}]}]},"streamSettings":{"network":"tcp","security":"reality",
"realitySettings":{"serverName":"ya.ru","fingerprint":"firefox","publicKey":"PBK","shortId":"ab"}}}`

func mutate(t *testing.T, f func(m map[string]any)) json.RawMessage {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(vlessOut), &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	b, _ := json.Marshal(m)
	return b
}

func user(m map[string]any) map[string]any {
	vnext := m["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)
	return vnext["users"].([]any)[0].(map[string]any)
}

func reality(m map[string]any) map[string]any {
	return m["streamSettings"].(map[string]any)["realitySettings"].(map[string]any)
}

// Другой пользователь, имя, порядок ключей, пробелы — тот же конфиг, тот же хеш.
func TestConfigHash_SameConfig(t *testing.T) {
	base := ConfigHash(json.RawMessage(vlessOut))
	if len(base) != 64 {
		t.Fatalf("хеш %q, ждали 64 hex", base)
	}
	same := map[string]json.RawMessage{
		"другой uuid": mutate(t, func(m map[string]any) {
			user(m)["id"] = "22222222-2222-2222-2222-222222222222"
		}),
		"другой email": mutate(t, func(m map[string]any) { user(m)["email"] = "b@y" }),
		"другой tag":   mutate(t, func(m map[string]any) { m["tag"] = "Австрия - (1,2/50 ГБ)" }),
		"пробелы и порядок": json.RawMessage(strings.Replace(vlessOut,
			`{"tag":"proxy","protocol":"vless",`, `{ "protocol" : "vless" , "tag" : "x" , `, 1)),
	}
	for name, raw := range same {
		if got := ConfigHash(raw); got != base {
			t.Errorf("%s: хеш изменился", name)
		}
	}
}

// Любой параметр подключения меняет хеш.
func TestConfigHash_DifferentConfig(t *testing.T) {
	base := ConfigHash(json.RawMessage(vlessOut))
	diff := map[string]func(m map[string]any){
		"sni":  func(m map[string]any) { reality(m)["serverName"] = "vk.com" },
		"fp":   func(m map[string]any) { reality(m)["fingerprint"] = "chrome" },
		"sid":  func(m map[string]any) { reality(m)["shortId"] = "cd" },
		"flow": func(m map[string]any) { user(m)["flow"] = "" },
		"net":  func(m map[string]any) { m["streamSettings"].(map[string]any)["network"] = "xhttp" },
	}
	for name, f := range diff {
		if ConfigHash(mutate(t, f)) == base {
			t.Errorf("%s: хеш не изменился", name)
		}
	}
}

func TestConfigHash_BadJSON(t *testing.T) {
	if got := ConfigHash(json.RawMessage(`{не json`)); got != "" {
		t.Errorf("ждали пустой хеш, получили %q", got)
	}
}
