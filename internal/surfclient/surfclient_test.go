package surfclient

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The UA comes from the library's Chrome-on-Windows profile and its Chrome
// version moves with every surf release, so only the shape and the agreement
// with ChromeProdVersion are asserted — never a literal version.
func TestChromeWindowsUAMatchesImpersonate(t *testing.T) {
	ua := ChromeWindowsUA()
	if !strings.Contains(ua, "Windows NT 10.0") {
		t.Fatalf("ChromeWindowsUA = %q, want Windows", ua)
	}
	ver := ChromeProdVersion()
	if !strings.Contains(ua, "Chrome/"+ver+" ") {
		t.Fatalf("ChromeProdVersion = %q, want the version carried by UA %q", ver, ua)
	}
}

func TestExtensionOriginHeaders(t *testing.T) {
	var got http.Header
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		io.WriteString(w, "ok")
	}))
	t.Cleanup(ts.Close)

	client := New(Options{ExtensionOrigin: HolaExtOrigin, Session: true})
	resp, err := client.Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	// What a fetch from the Hola extension's service worker sends.
	for name, want := range map[string]string{
		"Origin":         HolaExtOrigin,
		"Sec-Fetch-Site": "none",
		"Sec-Fetch-Mode": "cors",
		"Sec-Fetch-Dest": "empty",
		"Accept":         "*/*",
	} {
		if got.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, got.Get(name), want)
		}
	}
	// Navigation-only headers the profile adds for a GET must not survive.
	for _, name := range []string{"Referer", "Upgrade-Insecure-Requests", "Sec-Fetch-User"} {
		if got.Get(name) != "" {
			t.Errorf("%s = %q, want absent", name, got.Get(name))
		}
	}
	// UA and sec-ch-ua are two halves of one identity: a mismatch is a bot tell.
	ver := ChromeProdVersion()
	if ua := got.Get("User-Agent"); !strings.Contains(ua, "Chrome/"+ver+" ") {
		t.Errorf("User-Agent = %q, want Chrome/%s", ua, ver)
	}
	major := strings.SplitN(ver, ".", 2)[0]
	if ch := got.Get("Sec-Ch-Ua"); !strings.Contains(ch, fmt.Sprintf(`v="%s"`, major)) {
		t.Errorf("Sec-Ch-Ua = %q, want major version %s of the UA", ch, major)
	}
}
