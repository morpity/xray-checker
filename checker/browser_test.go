package checker

import (
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// Сервер с HTTP/2 и без: прямая проверка должна дойти в обоих случаях и прислать заголовки Chrome.
func TestBrowserTransportH1AndH2(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Proto", r.Proto)
			w.Header().Set("X-UA", r.UserAgent())
			io.WriteString(w, "ok")
		}))
		srv.EnableHTTP2 = h2
		srv.StartTLS()

		roots := x509.NewCertPool()
		roots.AddCert(srv.Certificate())
		client := &http.Client{Transport: &browserTransport{roots: roots}}

		resp, err := client.Get(srv.URL)
		if err != nil {
			srv.Close()
			t.Fatalf("h2=%v: %v", h2, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		srv.Close()

		wantProto := "HTTP/1.1"
		if h2 {
			wantProto = "HTTP/2.0"
		}
		if resp.StatusCode != 200 || string(body) != "ok" || resp.Header.Get("X-Proto") != wantProto ||
			resp.Header.Get("X-UA") != chromeHeaders["User-Agent"] {
			t.Fatalf("h2=%v: status=%d body=%q proto=%q ua=%q", h2, resp.StatusCode, body,
				resp.Header.Get("X-Proto"), resp.Header.Get("X-UA"))
		}
	}
}

// Живой сайт — только по CHECKER_LIVE_URL=https://... (в обычном go test не ходит в сеть).
func TestBrowserTransportLive(t *testing.T) {
	u := os.Getenv("CHECKER_LIVE_URL")
	if u == "" {
		t.Skip("CHECKER_LIVE_URL не задан")
	}
	resp, err := (&http.Client{Transport: newBrowserTransport()}).Get(u)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	t.Logf("%s: %s %d, %d байт", u, resp.Proto, resp.StatusCode, n)
}
