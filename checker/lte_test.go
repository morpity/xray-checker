package checker

import "testing"

// LTE online: проверка раз в 3 прохода, скачивание на каждой второй; провал — каждый проход целиком.
func TestLTEPlan(t *testing.T) {
	pc := &ProxyChecker{}
	pc.SetLTE("[LTE]", 3, 2, "youtube.com", 20000)
	key := proxyMetricLabels{name: "x"}
	ok := &proxyResult{status: true, checks: []DownloadCheck{{Success: true}}}

	got := ""
	plan := func(prev *proxyResult) {
		c, h := pc.ltePlan(key, prev)
		switch {
		case !c:
			got += "."
		case h:
			got += "H"
		default:
			got += "L"
		}
	}
	plan(nil) // первый раз — полная
	for i := 0; i < 11; i++ {
		plan(ok)
	}
	if want := "H..L..H..L.."; got != want {
		t.Fatalf("online: got %q want %q", got, want)
	}

	got = ""
	bad := &proxyResult{status: false}
	plan(bad) // провал — проверка каждый проход и целиком
	plan(bad)
	plan(ok) // последняя проверка прошла — снова реже
	plan(ok)
	plan(ok)
	if want := "HH..L"; got != want { // провалы — каждый проход; прошёл — снова реже
		t.Fatalf("after fail: got %q want %q", got, want)
	}
}

// Неудача из кеша не берётся.
func TestPrevCheckOnlySuccess(t *testing.T) {
	prev := &proxyResult{checks: []DownloadCheck{{URL: "a", Via: "xray", Success: false}, {URL: "b", Via: "xray", Success: true}}}
	if _, ok := prevCheck(prev, "a"); ok {
		t.Fatal("failed check reused")
	}
	if _, ok := prevCheck(prev, "b"); !ok {
		t.Fatal("ok check not reused")
	}
}
