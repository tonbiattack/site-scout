package normalize

import "testing"

func TestURL(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"example.com", "https://example.com/"},
		{"Example.COM/Path/", "https://example.com/Path"},
		{"http://example.com:80/a", "http://example.com/a"},
		{"https://example.com:443/a", "https://example.com/a"},
		{"https://example.com/a?utm_source=x&b=2&a=1#top", "https://example.com/a?a=1&b=2"},
		{"https://example.com//a//b", "https://example.com/a/b"},
		{"https://user:pass@example.com/x", "https://example.com/x"},
		{"https://example.com/?fbclid=1&q=go", "https://example.com/?q=go"},
		{"  https://example.com/a  ", "https://example.com/a"},
		{"https://日本語.jp/", "https://xn--wgv71a119e.jp/"},
		{"http://127.0.0.1:8111/", "http://127.0.0.1:8111/"},
	}
	for _, c := range cases {
		got, err := URL(c.in)
		if err != nil {
			t.Errorf("URL(%q) error: %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("URL(%q) = %q, want %q", c.in, got, c.want)
		}
		again, err := URL(got)
		if err != nil || again != got {
			t.Errorf("URL(%q) is not idempotent: %q (%v)", got, again, err)
		}
	}
}

func TestURLRejectsEmpty(t *testing.T) {
	for _, in := range []string{"", "   ", "#", "https://"} {
		if _, err := URL(in); err == nil {
			t.Errorf("URL(%q) should fail", in)
		}
	}
}

func TestHost(t *testing.T) {
	cases := map[string]string{
		"https://example.com/a":       "example.com",
		"http://www.Example.com:8080": "www.example.com",
		"https://xn--wgv71a119e.jp/":  "xn--wgv71a119e.jp",
	}
	for in, want := range cases {
		if got := Host(in); got != want {
			t.Errorf("Host(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsHTTP(t *testing.T) {
	for _, ok := range []string{"http://a.example", "https://a.example/x", "example.com"} {
		if !IsHTTP(ok) {
			t.Errorf("IsHTTP(%q) = false", ok)
		}
	}
	for _, bad := range []string{"javascript:alert(1)", "mailto:a@example.com", "tel:03-0000-0000", "data:text/html,x", ""} {
		if IsHTTP(bad) {
			t.Errorf("IsHTTP(%q) = true", bad)
		}
	}
}

func TestSameSite(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"example.com", "example.com", true},
		{"www.example.com", "example.com", true},
		{"a.example.com", "b.example.com", true},
		{"shop.co.jp", "www.shop.co.jp", true},
		{"shop.co.jp", "other.co.jp", false},
		{"example.com", "example.net", false},
		{"evil-example.com", "example.com", false},
		{"a.example.com", "example.co.jp", false},
	}
	for _, c := range cases {
		if got := SameSite(c.a, c.b); got != c.want {
			t.Errorf("SameSite(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestResolve(t *testing.T) {
	cases := []struct {
		base, href, want string
	}{
		{"https://example.com/a/b", "/x", "https://example.com/x"},
		{"https://example.com/a/b", "c", "https://example.com/a/c"},
		{"https://example.com/a/b", "https://other.example/z", "https://other.example/z"},
		{"https://example.com/", "//cdn.example/x", "https://cdn.example/x"},
	}
	for _, c := range cases {
		got, err := Resolve(c.base, c.href)
		if err != nil {
			t.Errorf("Resolve(%q, %q) error: %v", c.base, c.href, err)
			continue
		}
		if got != c.want {
			t.Errorf("Resolve(%q, %q) = %q, want %q", c.base, c.href, got, c.want)
		}
	}
	for _, bad := range []string{"javascript:void(0)", "mailto:a@example.com", "tel:1", "#frag", ""} {
		if got, err := Resolve("https://example.com/", bad); err == nil {
			t.Errorf("Resolve(%q) should fail, got %q", bad, got)
		}
	}
}
