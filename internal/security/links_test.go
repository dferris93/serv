package security

import (
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestSignedLinks(t *testing.T) {
	now := time.Unix(123456789, 0)
	until := now.Add(10 * time.Second)
	key := &LinkKey{secret: []byte(strings.Repeat("a", 32))}
	other := &LinkKey{secret: []byte(strings.Repeat("b", 32))}
	for _, purpose := range []LinkPurpose{DownloadLink, UploadLink} {
		raw, err := key.Issue("https://Site.example:8443/100%25%20sample", purpose, until)
		if err != nil {
			t.Fatal(err)
		}
		u, err := url.Parse(raw)
		if err != nil || key.Verify("site.example:8443", u, now) != purpose {
			t.Fatal("valid link rejected")
		}
		if other.Verify(u.Host, u, now) != "" || key.Verify("site.example", u, now) != "" ||
			key.Verify(u.Host, u, until) != "" {
			t.Fatal("wrong key, host or expiry accepted")
		}
		for _, query := range []string{"", u.RawQuery + "&" + u.RawQuery, u.RawQuery + "&q=x",
			strings.Replace(u.RawQuery, "123456799000", "123456800000", 1),
			strings.Replace(u.RawQuery, string(purpose), "other", 1)} {
			bad := *u
			bad.RawQuery = query
			if key.Verify(bad.Host, &bad, now) != "" {
				t.Fatal("invalid query accepted")
			}
		}
		u.Path += "other"
		if key.Verify(u.Host, u, now) != "" {
			t.Fatal("different path accepted")
		}
	}
	for _, raw := range []string{"https://site:443/x", "http://site:80/x"} {
		link, err := key.Issue(raw, DownloadLink, until)
		u, parseErr := url.Parse(link)
		if err != nil || parseErr != nil || u.Host != "site" || key.Verify("site", u, now) != DownloadLink {
			t.Fatal("default port was not normalized")
		}
	}
	for _, raw := range []string{"", "/x", "https://user@site/x", "ftp://site/x", "https://site/", "https://site/x/../y",
		"https://site/x?existing", "https://site/x#fragment", "https://site/x/", "https://site/%00"} {
		if _, err := key.Issue(raw, DownloadLink, until); err == nil {
			t.Fatalf("invalid file URL accepted: %s", raw)
		}
	}
}
