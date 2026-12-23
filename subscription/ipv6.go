package subscription

import (
	"net"
	"sync"
	"time"

	"xray-checker/logger"
)

// Есть ли у точки IPv6: без него IPv6-адреса хостов не проверяем — такая проверка всегда красная
// и говорит о точке, а не о хосте (23-12, ложный «Локации офлайн» по [LTE] #3).
// Проверяем настоящим соединением, а не по адресу на интерфейсе: адрес бывает и без выхода в интернет.
// Три разные компании — в России часть адресов режут; хватает любого ответившего.
var ipv6Targets = []string{
	"[2a02:6b8::2:242]:443",      // ya.ru
	"[2606:4700:4700::1111]:443", // Cloudflare
	"[2001:4860:4860::8888]:443", // Google
}

const (
	ipv6DialTimeout = 3 * time.Second
	// Столько неудач подряд — IPv6 пропал. Одна не в счёт: список хостов сменился бы на один проход,
	// а смена списка — перезапуск xray.
	ipv6LostAfter = 2
)

var dialIPv6 = func(addr string) error {
	conn, err := net.DialTimeout("tcp6", addr, ipv6DialTimeout)
	if err != nil {
		return err
	}
	return conn.Close()
}

var ipv6State struct {
	sync.Mutex
	known, has bool
	fails      int
}

// refreshIPv6 проверяет IPv6 точки заново; вызывается раз в проход, перед раскрытием доменов.
func refreshIPv6() bool {
	answers := make(chan bool, len(ipv6Targets))
	dial := dialIPv6 // отставшие соединения доживают после выхода, а тесты подмену уже вернули
	for _, addr := range ipv6Targets {
		go func() { answers <- dial(addr) == nil }()
	}
	ok := false
	for range ipv6Targets {
		if <-answers {
			ok = true
			break
		}
	}

	s := &ipv6State
	s.Lock()
	defer s.Unlock()
	before, wasKnown := s.has, s.known
	s.known = true
	if ok {
		s.has, s.fails = true, 0
	} else if s.fails++; s.fails >= ipv6LostAfter {
		s.has = false
	}
	if !wasKnown || before != s.has {
		logger.Info("IPv6 at this probe: %t", s.has)
	}
	return s.has
}

// HasIPv6 — есть ли у точки IPv6, для отчёта. nil — не проверяли (PROXY_RESOLVE_DOMAINS=false).
func HasIPv6() *bool {
	s := &ipv6State
	s.Lock()
	defer s.Unlock()
	if !s.known {
		return nil
	}
	has := s.has
	return &has
}
