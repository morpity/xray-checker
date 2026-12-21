package config

import (
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
)

// Точка NPVPN (задан REPORT_URL) проверяет ровно так, как зашито в образ: все точки шлют в один дашборд,
// и он сравнивает их между собой. Настройки проверок и подписки из env точки не берутся — иначе старый
// probe.env (PROXY_DOWNLOAD_URL, PROXY_DOWNLOAD_MIN_SIZE…) молча меняет, что проверяет точка.
// Точка задаёт только, кто она и куда шлёт (REPORT_*, PROBE_*), и своё из keepFromEnv (KeptEnv).
// Без REPORT_URL (обычный xray-checker) env работает как раньше.

// Остаются из env — то, что своё у каждой точки: её подписки (секрет), включён ли у неё проход Lifetime,
// HWID чужих подписок (секрет), локальные порты xray. Остальное в Subscription, Proxy, Lifetime, Foreign
// фиксировано: интервал и адрес прохода Lifetime, прод чужих подписок — те же на всех точках.
var keepFromEnv = map[string]bool{
	"subscription-url":         true,
	"lifetime-enabled":         true,
	"lifetime-xray-start-port": true,
	"foreign-subscription-url": true,
	"foreign-hwid":             true,
}

// fixedGroups — группы настроек, которые у точки NPVPN фиксированы (кроме keepFromEnv).
func fixedGroups(c *CLI) []reflect.Value {
	return []reflect.Value{
		reflect.ValueOf(&c.Subscription).Elem(),
		reflect.ValueOf(&c.Proxy).Elem(),
		reflect.ValueOf(&c.Lifetime).Elem(),
		reflect.ValueOf(&c.Foreign).Elem(),
	}
}

// KeptEnv — env-переменные из фиксированных групп, которые точка всё же читает (keepFromEnv), для строки в лог:
// список из того же keepFromEnv, поэтому лог не расходится с кодом.
func KeptEnv() []string {
	var kept []string
	for _, group := range fixedGroups(&CLI{}) {
		t := group.Type()
		for i := 0; i < t.NumField(); i++ {
			if f := t.Field(i); keepFromEnv[f.Tag.Get("name")] && f.Tag.Get("env") != "" {
				kept = append(kept, f.Tag.Get("env"))
			}
		}
	}
	return kept
}

// FixProbeSettings возвращает фиксированные поля к значениям по умолчанию, если задан REPORT_URL.
// Результат — env-переменные, которые были заданы и проигнорированы (для строки в лог).
func FixProbeSettings(c *CLI) ([]string, error) {
	if strings.TrimSpace(c.Report.URL) == "" {
		return nil, nil
	}
	var ignored []string
	for _, group := range fixedGroups(c) {
		t := group.Type()
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if keepFromEnv[f.Tag.Get("name")] {
				continue
			}
			if env := f.Tag.Get("env"); env != "" {
				if _, set := os.LookupEnv(env); set {
					ignored = append(ignored, env)
				}
			}
			if err := setDefault(group.Field(i), f.Tag.Get("default")); err != nil {
				return nil, fmt.Errorf("%s: %w", f.Name, err)
			}
		}
	}
	return ignored, nil
}

// setDefault записывает в поле значение тега default — тем же разбором, что kong: списки через запятую.
func setDefault(v reflect.Value, def string) error {
	switch v.Kind() {
	case reflect.String:
		v.SetString(def)
	case reflect.Bool:
		b, err := strconv.ParseBool(def)
		if err != nil {
			return err
		}
		v.SetBool(b)
	case reflect.Int, reflect.Int64:
		n, err := strconv.ParseInt(def, 10, 64)
		if err != nil {
			return err
		}
		v.SetInt(n)
	case reflect.Slice:
		if def == "" {
			v.Set(reflect.Zero(v.Type()))
			return nil
		}
		v.Set(reflect.ValueOf(strings.Split(def, ",")))
	default:
		return fmt.Errorf("тип %s не поддержан", v.Kind())
	}
	return nil
}
