package tunnel

import (
	"bufio"
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/NeozonS/hola-proxy/internal/chrometls"
	"github.com/NeozonS/hola-proxy/internal/core"
)

const (
	proxyConnectMethod       = "CONNECT"
	proxyHostHeader          = "Host"
	proxyAuthorizationHeader = "Proxy-Authorization"
)

// ProxyDialer establishes a CONNECT tunnel through a Hola HTTPS proxy.
// Optionally hides SNI in the outer TLS handshake.
type ProxyDialer struct {
	address       string
	tlsServerName string
	userAgent     string
	auth          core.AuthProvider
	next          core.ContextDialer
	caPool        *x509.CertPool
	hideSNI       bool
}

// NewProxyDialer creates a ProxyDialer. userAgent is sent with the CONNECT
// request the way a browser does; empty omits the header.
func NewProxyDialer(address, tlsServerName, userAgent string, caPool *x509.CertPool, auth core.AuthProvider, hideSNI bool, nextDialer core.ContextDialer) *ProxyDialer {
	return &ProxyDialer{
		address:       address,
		tlsServerName: tlsServerName,
		userAgent:     userAgent,
		auth:          auth,
		next:          nextDialer,
		caPool:        caPool,
		hideSNI:       hideSNI,
	}
}

// ProxyDialerFromURL turns http(s)://[user:pass@]host[:port] into a ProxyDialer.
// Used for the -proxy chain flag.
func ProxyDialerFromURL(u *url.URL, caPool *x509.CertPool, userAgent string, next core.ContextDialer) (*ProxyDialer, error) {
	host := u.Hostname()
	port := u.Port()
	tlsServerName := ""
	var auth core.AuthProvider

	switch strings.ToLower(u.Scheme) {
	case "http":
		if port == "" {
			port = "80"
		}
	case "https":
		if port == "" {
			port = "443"
		}
		tlsServerName = host
	default:
		return nil, errors.New("unsupported proxy type")
	}

	address := net.JoinHostPort(host, port)

	if u.User != nil {
		username := u.User.Username()
		password, _ := u.User.Password()
		authHeader := core.BasicAuthHeader(username, password)
		auth = func() string {
			return authHeader
		}
	}
	return NewProxyDialer(address, tlsServerName, userAgent, caPool, auth, false, next), nil
}

// handshakeProxyTLS wraps conn in the TLS session the impersonated browser
// sends to a proxy: Chrome's ClientHello, the server name hidden when
// requested, the certificate always verified against serverName.
func handshakeProxyTLS(ctx context.Context, conn net.Conn, serverName string, hideSNI bool, roots *x509.CertPool) (net.Conn, error) {
	sni := serverName
	if hideSNI {
		sni = ""
	}
	return chrometls.Default.Handshake(ctx, conn, chrometls.Options{
		SNI:        sni,
		VerifyName: serverName,
		Roots:      roots,
	})
}

func (d *ProxyDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, errors.New("bad network specified for DialContext: only tcp is supported")
	}

	var authHeader string
	if d.auth != nil {
		authHeader = d.auth()
	}
	rawreq, err := ConnectRequest(address, d.userAgent, authHeader)
	if err != nil {
		return nil, err
	}

	conn, err := d.next.DialContext(ctx, "tcp", d.address)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()

	if d.tlsServerName != "" {
		tlsConn, err := handshakeProxyTLS(ctx, conn, d.tlsServerName, d.hideSNI, d.caPool)
		if err != nil {
			return nil, err
		}
		conn = tlsConn
	}

	if _, err := conn.Write(rawreq); err != nil {
		return nil, err
	}

	proxyResp, err := readResponse(conn, &http.Request{Method: proxyConnectMethod})
	if err != nil {
		return nil, err
	}

	if proxyResp.StatusCode != http.StatusOK {
		if proxyResp.StatusCode == http.StatusForbidden &&
			proxyResp.Header.Get("X-Hola-Error") == "Forbidden Host" {
			return nil, UpstreamBlockedError
		}
		return nil, &core.UpstreamError{StatusCode: proxyResp.StatusCode, Status: proxyResp.Status}
	}
	ok = true
	return conn, nil
}

func (d *ProxyDialer) Dial(network, address string) (net.Conn, error) {
	return d.DialContext(context.Background(), network, address)
}

// ConnectRequest renders a proxy CONNECT request header for header in the
// order Chrome sends it: request line, Host, Proxy-Connection, User-Agent
// and the credentials last. Empty userAgent or authHeader omit the header.
// Everything that lands in a header line is checked for CR, LF and NUL so a
// crafted target can neither split the request nor inject headers.
func ConnectRequest(address, userAgent, authHeader string) ([]byte, error) {
	if !validHeaderField(address) {
		return nil, errors.New("invalid CONNECT address")
	}

	var req strings.Builder
	req.WriteString(proxyConnectMethod)
	req.WriteByte(' ')
	req.WriteString(address)
	req.WriteString(" HTTP/1.1\r\n")
	req.WriteString(proxyHostHeader)
	req.WriteString(": ")
	req.WriteString(address)
	req.WriteString("\r\nProxy-Connection: keep-alive\r\n")
	if userAgent != "" {
		if !validHeaderField(userAgent) {
			return nil, errors.New("invalid User-Agent")
		}
		req.WriteString("User-Agent: ")
		req.WriteString(userAgent)
		req.WriteString("\r\n")
	}
	if authHeader != "" {
		if !validHeaderField(authHeader) {
			return nil, errors.New("invalid proxy authorization header")
		}
		req.WriteString(proxyAuthorizationHeader)
		req.WriteString(": ")
		req.WriteString(authHeader)
		req.WriteString("\r\n")
	}
	req.WriteString("\r\n")
	return []byte(req.String()), nil
}

func validHeaderField(s string) bool {
	return !strings.ContainsAny(s, "\r\n\x00")
}

// readResponse drains bytes one at a time until \r\n\r\n, then parses the
// response. We can't use http.ReadResponse directly because the connection
// may be reused for the tunnel afterwards.
func readResponse(r io.Reader, req *http.Request) (*http.Response, error) {
	endOfResponse := []byte("\r\n\r\n")
	buf := &bytes.Buffer{}
	b := make([]byte, 1)
	for {
		n, err := r.Read(b)
		if n < 1 && err == nil {
			continue
		}
		buf.Write(b)
		sl := buf.Bytes()
		if len(sl) < len(endOfResponse) {
			continue
		}
		if bytes.Equal(sl[len(sl)-4:], endOfResponse) {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	return http.ReadResponse(bufio.NewReader(buf), req)
}
