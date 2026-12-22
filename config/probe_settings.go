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
// Точка задаёт только, кто она и куда шлёт: SUBSCRIPTION_URL, REPORT_URL, REPORT_TOKEN, PROBE_SLUG.
// Без REPORT_URL (обычный xray-checker) env работает как раньше.

// subscription-url — адрес подписки точки, его не трогаем; остальное в Subscription и всё в Proxy — фиксировано.
var keepFromEnv = map[string]bool{"subscription-url": true}

// FixProbeSettings возвращает фиксированные поля к значениям по умолчанию, если задан REPORT_URL.
// Результат — env-переменные, которые были заданы и проигнорированы (для строки в лог).
func FixProbeSettings(c *CLI) ([]string, error) {
	if strings.TrimSpace(c.Report.URL) == "" {
		return nil, nil
	}
	var ignored []string
	for _, group := range []reflect.Value{
		reflect.ValueOf(&c.Subscription).Elem(),
		reflect.ValueOf(&c.Proxy).Elem(),
	} {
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
