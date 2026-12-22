package checker

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"

	utls "github.com/refraction-networking/utls"
	"golang.org/x/net/http2"
)

// Прямые проверки ходят как браузер: рукопожатие TLS с отпечатком Chrome (uTLS)
// и заголовки Chrome. Иначе сайт видит Go-клиента и может отвечать ему не так, как человеку.

// Заголовки Chrome. Accept-Encoding не ставим: его добавит транспорт Go сам
// и сам распакует ответ — иначе считали бы сжатые байты.
var chromeHeaders = map[string]string{
	"User-Agent":      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
	"Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8",
}

// browserTransport: каждое соединение новое (как раньше с DisableKeepAlives).
type browserTransport struct {
	roots *x509.CertPool // nil — системные корневые сертификаты; в тестах свой
}

func newBrowserTransport() http.RoundTripper { return &browserTransport{} }

func (t *browserTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	for k, v := range chromeHeaders {
		if req.Header.Get(k) == "" {
			req.Header.Set(k, v)
		}
	}
	if req.URL.Scheme != "https" {
		return (&http.Transport{DisableKeepAlives: true}).RoundTrip(req)
	}

	conn, err := t.dialChrome(req.Context(), req.URL.Hostname(), req.URL.Port())
	if err != nil {
		return nil, err
	}

	// Chrome предлагает HTTP/2; что выбрал сайт — видно после рукопожатия.
	if conn.ConnectionState().NegotiatedProtocol == "h2" {
		cc, err := (&http2.Transport{}).NewClientConn(conn)
		if err != nil {
			conn.Close()
			return nil, err
		}
		resp, err := cc.RoundTrip(req)
		if err != nil {
			cc.Close()
			return nil, err
		}
		resp.Body = &closeWith{ReadCloser: resp.Body, c: cc} // соединение закрываем вместе с телом
		return resp, nil
	}

	// HTTP/1.1 по уже открытому соединению: транспорт берёт его один раз и закрывает после ответа.
	h1 := &http.Transport{
		DisableKeepAlives: true,
		DialTLSContext:    func(context.Context, string, string) (net.Conn, error) { return conn, nil },
	}
	resp, err := h1.RoundTrip(req)
	if err != nil {
		conn.Close()
	}
	return resp, err
}

// dialChrome: TCP-соединение и рукопожатие TLS с ClientHello последнего Chrome из uTLS.
func (t *browserTransport) dialChrome(ctx context.Context, host, port string) (*utls.UConn, error) {
	if port == "" {
		port = "443"
	}
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, err
	}
	conn := utls.UClient(raw, &utls.Config{ServerName: host, RootCAs: t.roots}, utls.HelloChrome_Auto)
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

type closeWith struct {
	io.ReadCloser
	c io.Closer
}

func (b *closeWith) Close() error {
	err := b.ReadCloser.Close()
	b.c.Close()
	return err
}
