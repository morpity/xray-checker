package reporter

import (
	"testing"

	"xray-checker/checker"
)

// Ловит: свой конфиг «жив» по общему online или по прямой проверке, а не по YouTube через хост —
// тогда у своих и чужих разное правило «жив», и топ хостеров сравнивает разное.
func TestOwnAlive(t *testing.T) {
	yes := func() bool { return true }
	no := func() bool { return false }
	cases := []struct {
		name     string
		checks   []checker.DownloadCheck
		fallback func() bool
		want     bool
	}{
		{"YouTube через хост не пришёл, остальное ок", []checker.DownloadCheck{
			{URL: "https://speed.cloudflare.com/__down?bytes=100000", Via: "xray", Success: true},
			{URL: "https://www.youtube.com/", Via: "xray", Success: false},
		}, yes, false},
		{"YouTube через хост пришёл", []checker.DownloadCheck{
			{URL: "https://www.youtube.com/", Via: "xray", Success: true},
		}, no, true},
		{"YouTube напрямую не в счёт", []checker.DownloadCheck{
			{URL: "https://www.youtube.com/", Via: "direct", Success: true},
		}, no, false},
		{"проверки YouTube нет (LTE лёгкий проход) — общий online", nil, yes, true},
	}
	for _, c := range cases {
		if got := OwnAlive(c.checks, c.fallback); got != c.want {
			t.Errorf("%s: %v, ждали %v", c.name, got, c.want)
		}
	}
}
