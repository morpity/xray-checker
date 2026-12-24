package models

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// userFields — что в outbound'е своё у каждого пользователя или только имя.
// Их нет в хеше: один и тот же конфиг у любого пользователя даёт один хеш,
// и его можно найти в базе конфигов, где пользователей нет.
var userFields = map[string]bool{
	"id":          true, // UUID vless/vmess
	"password":    true, // trojan, shadowsocks, hysteria2
	"email":       true, // метка пользователя (у Marzban — константа)
	"tag":         true, // имя outbound'а
	"sendThrough": true, // некоторые подписки кладут сюда имя
}

// SameKey — ключ «1 в 1 тот же хост»: всё содержимое конфига, с UUID и паролем, кроме имени, номера и меток.
// Отличается хоть одно поле — ключ другой. Считается от структуры целиком: новое поле попадёт сюда само.
// Не наружу: внутри секреты.
func (pc *ProxyConfig) SameKey() string {
	c := *pc
	c.Name, c.Index, c.StableID = "", 0, ""
	c.Prod, c.SubName, c.SubURL, c.GroupName, c.MetricsLabels = "", "", "", "", nil
	c.ConfigJSON = nil // то же, что ConfigHash
	key, err := json.Marshal(c)
	if err != nil {
		return "" // не сравнить — сам по себе (checker.groupSame)
	}
	return string(key) + string(c.FragmentDialerSettings) // у него json:"-"
}

// ConfigHash — sha256 (hex, 64 символа) исходного outbound'а: на любой глубине
// удалены userFields, ключи отсортированы, без пробелов, числа как в исходнике.
// Правило повторяет база конфигов: тот же JSON → тот же хеш.
func ConfigHash(raw json.RawMessage) string {
	out := StrippedConfig(raw)
	if out == nil {
		return ""
	}
	sum := sha256.Sum256(out)
	return hex.EncodeToString(sum[:])
}

// StrippedConfig — outbound, из которого считается ConfigHash: без userFields, ключи отсортированы,
// без пробелов. Его checker шлёт в отчёт Lifetime: UUID и пароль на жизнь конфига не влияют.
// Не JSON — nil.
func StrippedConfig(raw json.RawMessage) json.RawMessage {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // 1000000 остаётся 1000000, а не 1e+06
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil
	}
	// json.Marshal сортирует ключи map и пишет без пробелов.
	out, err := json.Marshal(stripUserFields(v))
	if err != nil {
		return nil
	}
	return out
}

func stripUserFields(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if userFields[k] {
				delete(t, k)
				continue
			}
			t[k] = stripUserFields(val)
		}
	case []any:
		for i, val := range t {
			t[i] = stripUserFields(val)
		}
	}
	return v
}
