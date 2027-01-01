package surfclient

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	chromecommon "codeberg.org/enetx/surf/profiles/chrome/common"
)

// Opera and Chrome identities are two halves of one engine: the UA and
// sec-ch-ua must name the Opera release built on the profile's Chromium, and
// nothing may still claim to be Google Chrome.
func TestOperaIdentity(t *testing.T) {
	release, ok := OperaVersion()
	if !ok {
		t.Fatalf("no Opera release is listed for Chromium %s; add it to operaByChromeMajor", ChromeMajor())
	}
	operaMajor, _, _ := strings.Cut(release, ".")

	ua := OperaWindowsUA()
	if want := ChromeWindowsUA() + " OPR/" + operaMajor + ".0.0.0"; ua != want {
		t.Fatalf("OperaWindowsUA = %q, want %q", ua, want)
	}
	if !strings.Contains(ua, "Chrome/"+ChromeProdVersion()+" ") {
		t.Errorf("OperaWindowsUA = %q, want the profile's Chrome %s", ua, ChromeProdVersion())
	}

	ch := OperaSecCHUA()
	if want := fmt.Sprintf(`"Opera";v="%s"`, operaMajor); !strings.Contains(ch, want) {
		t.Errorf("OperaSecCHUA = %q, want %s", ch, want)
	}
	if strings.Contains(ch, "Google Chrome") {
		t.Errorf("OperaSecCHUA = %q still claims to be Google Chrome", ch)
	}
	if want := fmt.Sprintf(`"Chromium";v="%s"`, ChromeMajor()); !strings.Contains(ch, want) {
		t.Errorf("OperaSecCHUA = %q, want %s", ch, want)
	}
	// Everything but the product brand stays as the profile emits it.
	withoutProduct := strings.Replace(ch, `"Opera";v="`+operaMajor+`"`, "", 1)
	profile := strings.Replace(chromecommon.SecCHUA, `"Google Chrome";v="`+ChromeMajor()+`"`, "", 1)
	if withoutProduct != profile {
		t.Errorf("OperaSecCHUA deviates from the profile beyond the product brand:\n %q\n %q", withoutProduct, profile)
	}
}

// SurfEasy must see one coherent browser: Opera's tokens in UA and
// sec-ch-ua, the fetch metadata of a request the browser itself issues, and
// the API's own headers on top.
func TestOperaClientHeaders(t *testing.T) {
	var got http.Header
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(ts.Close)

	client := NewOpera(Options{Headers: map[string]string{"Accept": "application/json"}})
	req, err := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader("a=b"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header["SE-Client-Version"] = []string{"Stable " + mustOperaVersion(t)}
	req.Header["SE-Operating-System"] = []string{"Windows"}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	for name, want := range map[string]string{
		"User-Agent":          OperaWindowsUA(),
		"Sec-Ch-Ua":           OperaSecCHUA(),
		"Sec-Fetch-Site":      "none",
		"Sec-Fetch-Mode":      "cors",
		"Sec-Fetch-Dest":      "empty",
		"Accept":              "application/json",
		"Content-Type":        "application/x-www-form-urlencoded",
		"SE-Client-Version":   "Stable " + mustOperaVersion(t),
		"SE-Operating-System": "Windows",
	} {
		if got.Get(name) != want {
			t.Errorf("%s = %q, want %q", name, got.Get(name), want)
		}
	}
	for _, name := range []string{"Origin", "Referer", "Upgrade-Insecure-Requests", "Sec-Fetch-User"} {
		if got.Get(name) != "" {
			t.Errorf("%s = %q, want absent", name, got.Get(name))
		}
	}
}

func mustOperaVersion(t *testing.T) string {
	t.Helper()
	release, ok := OperaVersion()
	if !ok {
		t.Fatalf("no Opera release is listed for Chromium %s", ChromeMajor())
	}
	return release
}
