package models

import (
	"encoding/json"
	"reflect"
	"slices"
	"testing"
)

// Ловит: у хостов отличается поле, а checker считает их одним и проверяет только первый — второй получает чужой
// результат. Проходит по всем полям структуры, поэтому поймает и новое поле, которое в ключ не попало.
// Обратное — имя, номер, прод и метки хосты разными не делают.
func TestSameKeyCoversEveryField(t *testing.T) {
	same := []string{"Name", "Index", "StableID", "Prod", "SubName", "SubURL", "GroupName", "MetricsLabels", "ConfigJSON"}
	base := (&ProxyConfig{}).SameKey()
	typ := reflect.TypeOf(ProxyConfig{})
	for i := range typ.NumField() {
		var pc ProxyConfig
		f := reflect.ValueOf(&pc).Elem().Field(i)
		switch v := f.Addr().Interface().(type) {
		case *json.RawMessage:
			*v = json.RawMessage(`{"a":1}`)
		case *[]string:
			*v = []string{"a"}
		case *map[string]string:
			*v = map[string]string{"a": "b"}
		default:
			switch f.Kind() {
			case reflect.String:
				f.SetString("a")
			case reflect.Bool:
				f.SetBool(true)
			case reflect.Int, reflect.Int32:
				f.SetInt(7)
			default:
				t.Fatalf("%s: тип %s тест не умеет", typ.Field(i).Name, f.Type())
			}
		}
		name := typ.Field(i).Name
		if got := pc.SameKey() == base; got != slices.Contains(same, name) {
			t.Errorf("%s: тот же хост = %t", name, got)
		}
	}
}
