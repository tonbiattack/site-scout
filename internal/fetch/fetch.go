// Package fetch turns an HTTP response into the structured facts the
// diagnosis engine scores: headings, meta tags, links, images and text.
package fetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"strings"
	"time"

	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"

	"github.com/tonbiattack/site-scout/internal/safehttp"
)

// Doc holds the parsed parts of an HTML document that the checks use.
type Doc struct {
	Title           string
	MetaDescription string
	MetaKeywords    string
	Viewport        string
	Lang            string
	Canonical       string
	Robots          string
	ThemeColor      string
	H1              []string
	Headings        []Heading
	Links           []Link
	Images          []Image
	OG              map[string]string
	Twitter         map[string]string
	JSONLD          []string
	TextLength      int
	WordCount       int
	Scripts         int
	Stylesheets     int
	InlineStyles    int
	IFrames         []IFrame
	Forms           int
}

// Heading is one h1-h6 element.
type Heading struct {
	Level int
	Text  string
}

// Link is one anchor.
type Link struct {
	Href      string
	Text      string
	Rel       string
	AriaLabel string
	NoFollow  bool
}

// IFrame is one embedded frame; Title is what screen readers announce.
type IFrame struct {
	Src   string
	Title string
}

// Image is one img element. HasAlt is true when an alt attribute exists,
// including alt="" (which is a valid decorative image).
type Image struct {
	Src    string
	Alt    string
	HasAlt bool
	Width  string
	Height string
	Loading string
}

// Page is a fetched and parsed response.
type Page struct {
	URL         string
	FinalURL    string
	Status      int
	Header      http.Header
	ContentType string
	Body        []byte
	Elapsed     time.Duration
	Redirects   []string
	TLS         *tls.ConnectionState
	Truncated   bool
	Doc         *Doc
	ParseError  string
}

// Fetch requests rawURL and parses the body when it looks like HTML.
func Fetch(ctx context.Context, c *safehttp.Client, rawURL string) (*Page, error) {
	resp, err := c.Get(ctx, rawURL)
	if err != nil {
		return nil, err
	}
	return FromResponse(rawURL, resp)
}

// FromResponse builds a Page from an already fetched response.
func FromResponse(rawURL string, resp *safehttp.Response) (*Page, error) {
	p := &Page{
		URL:         rawURL,
		FinalURL:    resp.FinalURL,
		Status:      resp.Status,
		Header:      resp.Header,
		ContentType: resp.Header.Get("Content-Type"),
		Body:        resp.Body,
		Elapsed:     resp.Elapsed,
		Redirects:   resp.Redirects,
		TLS:         resp.TLS,
		Truncated:   resp.Truncated,
	}
	if isHTML(resp.Header, resp.Body) {
		doc, err := ParseHTML(resp.Body)
		if err != nil {
			p.ParseError = err.Error()
		} else {
			p.Doc = doc
		}
	}
	return p, nil
}

func isHTML(h http.Header, body []byte) bool {
	ct := strings.ToLower(h.Get("Content-Type"))
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml") {
		return true
	}
	if ct == "" {
		head := body
		if len(head) > 512 {
			head = head[:512]
		}
		lower := strings.ToLower(string(head))
		return strings.Contains(lower, "<!doctype html") || strings.Contains(lower, "<html")
	}
	return false
}

// ParseHTML parses body, transcoding legacy encodings to UTF-8.
func ParseHTML(body []byte) (*Doc, error) {
	doc := &Doc{OG: map[string]string{}, Twitter: map[string]string{}}
	if len(bytes.TrimSpace(body)) == 0 {
		return doc, nil
	}
	r, err := charset.NewReader(bytes.NewReader(body), "")
	if err != nil {
		return nil, err
	}
	root, err := html.Parse(r)
	if err != nil {
		return nil, err
	}
	var text strings.Builder
	walk(root, doc, &text)
	doc.TextLength = len([]rune(text.String()))
	doc.WordCount = countWords(text.String())
	return doc, nil
}

func walk(n *html.Node, doc *Doc, text *strings.Builder) {
	if n.Type == html.ElementNode {
		switch strings.ToLower(n.Data) {
		case "script":
			if typ := strings.ToLower(attr(n, "type")); strings.Contains(typ, "ld+json") {
				if s := strings.TrimSpace(textContent(n)); s != "" {
					doc.JSONLD = append(doc.JSONLD, s)
				}
			}
			doc.Scripts++
			return
		case "style":
			doc.InlineStyles++
			return
		case "title":
			if doc.Title == "" {
				doc.Title = collapse(textContent(n))
			}
			return
		case "meta":
			applyMeta(n, doc)
		case "link":
			applyLink(n, doc)
		case "h1", "h2", "h3", "h4", "h5", "h6":
			level := int(n.Data[1] - '0')
			t := collapse(textContent(n))
			doc.Headings = append(doc.Headings, Heading{Level: level, Text: t})
			if level == 1 {
				doc.H1 = append(doc.H1, t)
			}
		case "a":
			href := strings.TrimSpace(attr(n, "href"))
			if href != "" {
				doc.Links = append(doc.Links, Link{
					Href:      href,
					Text:      collapse(textContent(n)),
					Rel:       attr(n, "rel"),
					AriaLabel: strings.TrimSpace(attr(n, "aria-label")),
					NoFollow:  strings.Contains(strings.ToLower(attr(n, "rel")), "nofollow"),
				})
			}
		case "img":
			src := strings.TrimSpace(attr(n, "src"))
			if src == "" {
				src = strings.TrimSpace(attr(n, "data-src"))
			}
			alt, hasAlt := attrOK(n, "alt")
			doc.Images = append(doc.Images, Image{
				Src:     src,
				Alt:     alt,
				HasAlt:  hasAlt,
				Width:   attr(n, "width"),
				Height:  attr(n, "height"),
				Loading: attr(n, "loading"),
			})
			return
		case "iframe":
			doc.IFrames = append(doc.IFrames, IFrame{
				Src:   strings.TrimSpace(attr(n, "src")),
				Title: strings.TrimSpace(attr(n, "title")),
			})
		case "form":
			doc.Forms++
		case "html":
			doc.Lang = strings.TrimSpace(attr(n, "lang"))
		}
	}
	if n.Type == html.TextNode {
		if strings.TrimSpace(n.Data) != "" {
			text.WriteString(n.Data)
			text.WriteByte(' ')
		}
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		walk(c, doc, text)
	}
}

func applyMeta(n *html.Node, doc *Doc) {
	name := strings.ToLower(strings.TrimSpace(attr(n, "name")))
	prop := strings.ToLower(strings.TrimSpace(attr(n, "property")))
	content := strings.TrimSpace(attr(n, "content"))
	switch {
	case name == "description":
		doc.MetaDescription = content
	case name == "keywords":
		doc.MetaKeywords = content
	case name == "viewport":
		doc.Viewport = content
	case name == "robots":
		doc.Robots = strings.ToLower(content)
	case name == "theme-color":
		doc.ThemeColor = content
	case strings.HasPrefix(prop, "og:"):
		doc.OG[prop] = content
	case strings.HasPrefix(name, "twitter:"):
		doc.Twitter[name] = content
	}
}

func applyLink(n *html.Node, doc *Doc) {
	rel := strings.ToLower(strings.TrimSpace(attr(n, "rel")))
	href := strings.TrimSpace(attr(n, "href"))
	switch {
	case strings.Contains(rel, "canonical"):
		doc.Canonical = href
	case strings.Contains(rel, "stylesheet"):
		doc.Stylesheets++
	}
}

func attr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val
		}
	}
	return ""
}

func attrOK(n *html.Node, name string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val, true
		}
	}
	return "", false
}

func textContent(n *html.Node) string {
	var b strings.Builder
	var f func(*html.Node)
	f = func(x *html.Node) {
		if x.Type == html.TextNode {
			b.WriteString(x.Data)
			b.WriteByte(' ')
		}
		// Skip the contents of nested script/style elements, but not the text of
		// the node we were called on (that is how inline JSON-LD is read).
		if x != n && x.Type == html.ElementNode && (strings.EqualFold(x.Data, "script") || strings.EqualFold(x.Data, "style")) {
			return
		}
		for c := x.FirstChild; c != nil; c = c.NextSibling {
			f(c)
		}
	}
	f(n)
	return b.String()
}

func collapse(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func countWords(s string) int {
	n := 0
	inWord := false
	for _, r := range s {
		isSpace := r == ' ' || r == '\n' || r == '\t' || r == '\r' || r == '\u3000'
		if isSpace {
			inWord = false
			continue
		}
		if !inWord {
			n++
			inWord = true
		}
	}
	return n
}

// ErrNoHTML is returned when a check needs a parsed document but the response
// was not HTML.
var ErrNoHTML = errors.New("HTML ではないレスポンスのため解析できません")
