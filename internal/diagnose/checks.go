package diagnose

import (
	"crypto/x509"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/tonbiattack/site-scout/internal/fetch"
	"github.com/tonbiattack/site-scout/internal/model"
)

// mk builds a finding with the shared fields filled in.
func mk(cat model.Category, code, title string, sev model.Severity, weight int, st model.FindingStatus, msg, ev string) model.Finding {
	return model.Finding{
		Category: cat,
		Code:     code,
		Title:    title,
		Severity: sev,
		Weight:   weight,
		Status:   st,
		Message:  msg,
		Evidence: ev,
	}
}

func headerEvidence(h http.Header, names ...string) string {
	var parts []string
	for _, n := range names {
		if v := strings.TrimSpace(h.Get(n)); v != "" {
			parts = append(parts, fmt.Sprintf("%s: %s", n, clip(v, 160)))
		}
	}
	return strings.Join(parts, "\n")
}

func clip(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "…"
}

// checkReachability scores whether the page answered promptly over HTTPS.
func checkReachability(p *fetch.Page) []model.Finding {
	var out []model.Finding
	code := p.Status
	switch {
	case code >= 200 && code < 300:
		out = append(out, mk(model.CategoryReachability, "reachability.status", "HTTP ステータス",
			model.SeverityCritical, 60, model.FindingPass,
			fmt.Sprintf("HTTP %d で正常に応答しました", code),
			fmt.Sprintf("最終URL: %s", p.FinalURL)))
	case code >= 300 && code < 400:
		out = append(out, mk(model.CategoryReachability, "reachability.status", "HTTP ステータス",
			model.SeverityHigh, 60, model.FindingWarn,
			fmt.Sprintf("HTTP %d のリダイレクトが解決されていません", code),
			fmt.Sprintf("最終URL: %s", p.FinalURL)))
	case code >= 400 && code < 500:
		out = append(out, mk(model.CategoryReachability, "reachability.status", "HTTP ステータス",
			model.SeverityCritical, 60, model.FindingFail,
			fmt.Sprintf("HTTP %d が返りました（ページが存在しない可能性）", code),
			fmt.Sprintf("最終URL: %s", p.FinalURL)))
	case code >= 500:
		out = append(out, mk(model.CategoryReachability, "reachability.status", "HTTP ステータス",
			model.SeverityCritical, 60, model.FindingFail,
			fmt.Sprintf("HTTP %d（サーバーエラー）が返りました", code),
			fmt.Sprintf("最終URL: %s", p.FinalURL)))
	default:
		out = append(out, mk(model.CategoryReachability, "reachability.status", "HTTP ステータス",
			model.SeverityHigh, 60, model.FindingWarn,
			fmt.Sprintf("想定外のステータス %d です", code), ""))
	}

	if strings.HasPrefix(strings.ToLower(p.FinalURL), "https://") {
		out = append(out, mk(model.CategoryReachability, "reachability.https", "HTTPS 配信",
			model.SeverityHigh, 20, model.FindingPass, "HTTPS で配信されています", p.FinalURL))
	} else {
		out = append(out, mk(model.CategoryReachability, "reachability.https", "HTTPS 配信",
			model.SeverityHigh, 20, model.FindingFail,
			"HTTPS で配信されていません（HTTP のまま）", p.FinalURL))
	}

	ms := p.Elapsed.Milliseconds()
	switch {
	case ms < 800:
		out = append(out, mk(model.CategoryReachability, "reachability.ttfb", "応答時間",
			model.SeverityMedium, 20, model.FindingPass,
			fmt.Sprintf("応答まで %d ms（良好）", ms), fmt.Sprintf("実測: %d ms", ms)))
	case ms < 2500:
		out = append(out, mk(model.CategoryReachability, "reachability.ttfb", "応答時間",
			model.SeverityMedium, 20, model.FindingWarn,
			fmt.Sprintf("応答まで %d ms（やや遅い）", ms), fmt.Sprintf("実測: %d ms", ms)))
	default:
		out = append(out, mk(model.CategoryReachability, "reachability.ttfb", "応答時間",
			model.SeverityMedium, 20, model.FindingFail,
			fmt.Sprintf("応答まで %d ms（遅い）", ms), fmt.Sprintf("実測: %d ms", ms)))
	}

	if len(p.Redirects) > 0 {
		out = append(out, mk(model.CategoryReachability, "reachability.redirect", "リダイレクト",
			model.SeverityInfo, 0, model.FindingPass,
			fmt.Sprintf("%d 回のリダイレクトを経て最終 URL に到達しました", len(p.Redirects)),
			strings.Join(append(append([]string{}, p.Redirects...), p.FinalURL), "\n→ ")))
	}
	if len(p.Body) > 0 {
		out = append(out, mk(model.CategoryReachability, "reachability.body_size", "HTML サイズ",
			model.SeverityInfo, 0, model.FindingPass,
			fmt.Sprintf("HTML は %.1f KB", float64(len(p.Body))/1024),
			fmt.Sprintf("%d bytes", len(p.Body))))
	}
	return out
}

// checkSecurity scores transport security and defensive headers.
func checkSecurity(p *fetch.Page) []model.Finding {
	var out []model.Finding
	cert, tlsOK := certOf(p)
	if tlsOK {
		out = append(out, mk(model.CategorySecurity, "security.tls.valid", "TLS 証明書",
			model.SeverityCritical, 30, model.FindingPass,
			"TLS 証明書は有効です",
			fmt.Sprintf("発行元: %s\n有効期限: %s\n対象: %s",
				cert.Issuer.CommonName, cert.NotAfter.Format("2006-01-02"), clip(strings.Join(cert.DNSNames, ", "), 200))))
		days := int(time.Until(cert.NotAfter).Hours() / 24)
		switch {
		case days > 30:
			out = append(out, mk(model.CategorySecurity, "security.tls.expiry", "証明書の有効期限",
				model.SeverityHigh, 25, model.FindingPass,
				fmt.Sprintf("有効期限まで %d 日あります", days),
				cert.NotAfter.Format(time.RFC3339)))
		case days > 14:
			out = append(out, mk(model.CategorySecurity, "security.tls.expiry", "証明書の有効期限",
				model.SeverityHigh, 25, model.FindingWarn,
				fmt.Sprintf("有効期限まで %d 日です（更新が必要）", days),
				cert.NotAfter.Format(time.RFC3339)))
		default:
			out = append(out, mk(model.CategorySecurity, "security.tls.expiry", "証明書の有効期限",
				model.SeverityCritical, 25, model.FindingFail,
				fmt.Sprintf("有効期限まで %d 日です（まもなく失効）", days),
				cert.NotAfter.Format(time.RFC3339)))
		}
	} else if strings.HasPrefix(strings.ToLower(p.FinalURL), "https://") {
		out = append(out, mk(model.CategorySecurity, "security.tls.valid", "TLS 証明書",
			model.SeverityCritical, 30, model.FindingWarn,
			"HTTPS ですが証明書の情報を取得できませんでした", ""))
	} else {
		out = append(out, mk(model.CategorySecurity, "security.tls.valid", "TLS 証明書",
			model.SeverityCritical, 30, model.FindingFail,
			"HTTP のため TLS 証明書がありません", p.FinalURL))
	}

	h := p.Header
	hsts := strings.TrimSpace(h.Get("Strict-Transport-Security"))
	switch {
	case hsts != "":
		out = append(out, mk(model.CategorySecurity, "security.hsts", "HSTS",
			model.SeverityMedium, 15, model.FindingPass, "HSTS が設定されています", "Strict-Transport-Security: "+clip(hsts, 120)))
	case strings.HasPrefix(strings.ToLower(p.FinalURL), "https://"):
		out = append(out, mk(model.CategorySecurity, "security.hsts", "HSTS",
			model.SeverityMedium, 15, model.FindingWarn,
			"HSTS（Strict-Transport-Security）がありません", "HTTP へのダウングレード攻撃を防げません"))
	default:
		out = append(out, mk(model.CategorySecurity, "security.hsts", "HSTS",
			model.SeverityMedium, 15, model.FindingFail, "HTTP のため HSTS が意味を持ちません", ""))
	}

	csp := strings.TrimSpace(h.Get("Content-Security-Policy"))
	if csp != "" {
		out = append(out, mk(model.CategorySecurity, "security.csp", "CSP",
			model.SeverityLow, 10, model.FindingPass, "Content-Security-Policy が設定されています", clip(csp, 160)))
	} else {
		out = append(out, mk(model.CategorySecurity, "security.csp", "CSP",
			model.SeverityLow, 10, model.FindingWarn, "Content-Security-Policy がありません",
			"XSS の影響を抑えるヘッダーです"))
	}

	frame := strings.TrimSpace(h.Get("X-Frame-Options"))
	switch {
	case frame != "":
		out = append(out, mk(model.CategorySecurity, "security.frame", "クリックジャッキング対策",
			model.SeverityLow, 10, model.FindingPass, "X-Frame-Options が設定されています", frame))
	case strings.Contains(strings.ToLower(csp), "frame-ancestors"):
		out = append(out, mk(model.CategorySecurity, "security.frame", "クリックジャッキング対策",
			model.SeverityLow, 10, model.FindingPass, "CSP の frame-ancestors で制限されています", clip(csp, 160)))
	default:
		out = append(out, mk(model.CategorySecurity, "security.frame", "クリックジャッキング対策",
			model.SeverityLow, 10, model.FindingWarn,
			"X-Frame-Options / frame-ancestors の指定がありません", ""))
	}

	if strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
		out = append(out, mk(model.CategorySecurity, "security.nosniff", "MIME スニッフィング対策",
			model.SeverityLow, 5, model.FindingPass, "X-Content-Type-Options: nosniff が設定されています", ""))
	} else {
		out = append(out, mk(model.CategorySecurity, "security.nosniff", "MIME スニッフィング対策",
			model.SeverityLow, 5, model.FindingWarn, "X-Content-Type-Options: nosniff がありません", ""))
	}

	if rp := strings.TrimSpace(h.Get("Referrer-Policy")); rp != "" {
		out = append(out, mk(model.CategorySecurity, "security.referrer", "Referrer-Policy",
			model.SeverityLow, 5, model.FindingPass, "Referrer-Policy が設定されています", rp))
	} else {
		out = append(out, mk(model.CategorySecurity, "security.referrer", "Referrer-Policy",
			model.SeverityLow, 5, model.FindingWarn, "Referrer-Policy がありません", ""))
	}

	if srv := strings.TrimSpace(h.Get("Server")); srv != "" {
		out = append(out, mk(model.CategorySecurity, "security.server_header", "Server ヘッダー",
			model.SeverityInfo, 0, model.FindingPass, "Server ヘッダー: "+clip(srv, 80),
			"バージョンが含まれる場合は攻撃の手掛かりになります"))
	}
	return out
}

func certOf(p *fetch.Page) (*x509.Certificate, bool) {
	if p.TLS == nil || len(p.TLS.PeerCertificates) == 0 {
		return nil, false
	}
	return p.TLS.PeerCertificates[0], true
}

// checkContent scores the content/SEO facts found in the HTML.
func checkContent(p *fetch.Page) []model.Finding {
	d := p.Doc
	if d == nil {
		return []model.Finding{mk(model.CategoryContent, "content.html", "HTML 解析",
			model.SeverityHigh, 1, model.FindingSkip, "HTML ではないため解析をスキップしました", p.ContentType)}
	}
	var out []model.Finding

	titleLen := utf8.RuneCountInString(d.Title)
	switch {
	case d.Title == "":
		out = append(out, mk(model.CategoryContent, "content.title", "title",
			model.SeverityHigh, 20, model.FindingFail, "title タグがありません",
			"検索結果の見出しが空になります"))
	case titleLen < 10:
		out = append(out, mk(model.CategoryContent, "content.title", "title",
			model.SeverityMedium, 20, model.FindingWarn,
			fmt.Sprintf("title が %d 文字と短いです（推奨 10〜60 文字）", titleLen), "title: "+d.Title))
	case titleLen > 60:
		out = append(out, mk(model.CategoryContent, "content.title", "title",
			model.SeverityMedium, 20, model.FindingWarn,
			fmt.Sprintf("title が %d 文字と長いです（推奨 10〜60 文字）", titleLen), "title: "+clip(d.Title, 100)))
	default:
		out = append(out, mk(model.CategoryContent, "content.title", "title",
			model.SeverityHigh, 20, model.FindingPass,
			fmt.Sprintf("title が設定されています（%d 文字）", titleLen), "title: "+d.Title))
	}

	descLen := utf8.RuneCountInString(d.MetaDescription)
	switch {
	case d.MetaDescription == "":
		out = append(out, mk(model.CategoryContent, "content.description", "meta description",
			model.SeverityMedium, 15, model.FindingFail, "meta description がありません",
			"検索結果の説明文が自動生成されます"))
	case descLen < 50:
		out = append(out, mk(model.CategoryContent, "content.description", "meta description",
			model.SeverityLow, 15, model.FindingWarn,
			fmt.Sprintf("description が %d 文字と短いです（推奨 50〜160 文字）", descLen), "description: "+d.MetaDescription))
	case descLen > 160:
		out = append(out, mk(model.CategoryContent, "content.description", "meta description",
			model.SeverityLow, 15, model.FindingWarn,
			fmt.Sprintf("description が %d 文字と長いです（推奨 50〜160 文字）", descLen), "description: "+clip(d.MetaDescription, 200)))
	default:
		out = append(out, mk(model.CategoryContent, "content.description", "meta description",
			model.SeverityMedium, 15, model.FindingPass,
			fmt.Sprintf("meta description が設定されています（%d 文字）", descLen), "description: "+d.MetaDescription))
	}

	switch n := len(d.H1); {
	case n == 1:
		out = append(out, mk(model.CategoryContent, "content.h1", "h1 見出し",
			model.SeverityHigh, 15, model.FindingPass, "h1 が 1 つあります", "h1: "+d.H1[0]))
	case n == 0:
		out = append(out, mk(model.CategoryContent, "content.h1", "h1 見出し",
			model.SeverityHigh, 15, model.FindingFail, "h1 がありません",
			"ページの主題が機械的に伝わりません"))
	default:
		out = append(out, mk(model.CategoryContent, "content.h1", "h1 見出し",
			model.SeverityLow, 15, model.FindingWarn,
			fmt.Sprintf("h1 が %d 個あります（推奨 1 個）", n), strings.Join(d.H1, " / ")))
	}

	vp := strings.ToLower(d.Viewport)
	switch {
	case d.Viewport == "":
		out = append(out, mk(model.CategoryContent, "content.viewport", "viewport",
			model.SeverityHigh, 15, model.FindingFail, "viewport が設定されていません",
			"モバイルで縮小表示されます"))
	case strings.Contains(vp, "width=device-width"):
		out = append(out, mk(model.CategoryContent, "content.viewport", "viewport",
			model.SeverityHigh, 15, model.FindingPass, "モバイル対応の viewport が設定されています", "viewport: "+d.Viewport))
	default:
		out = append(out, mk(model.CategoryContent, "content.viewport", "viewport",
			model.SeverityMedium, 15, model.FindingWarn, "viewport に width=device-width がありません", "viewport: "+d.Viewport))
	}

	if d.Lang != "" {
		out = append(out, mk(model.CategoryContent, "content.lang", "lang 属性",
			model.SeverityMedium, 10, model.FindingPass, "html の lang が設定されています", "lang="+d.Lang))
	} else {
		out = append(out, mk(model.CategoryContent, "content.lang", "lang 属性",
			model.SeverityMedium, 10, model.FindingWarn, "html の lang がありません",
			"読み上げ・翻訳の精度に影響します"))
	}

	if strings.Contains(strings.ToLower(d.Robots), "noindex") {
		out = append(out, mk(model.CategoryContent, "content.robots", "robots meta",
			model.SeverityHigh, 10, model.FindingWarn, "noindex が指定されています",
			"検索結果に表示されません: robots="+d.Robots))
	} else {
		out = append(out, mk(model.CategoryContent, "content.robots", "robots meta",
			model.SeverityLow, 10, model.FindingPass, "noindex は指定されていません", ""))
	}

	if d.Canonical != "" {
		out = append(out, mk(model.CategoryContent, "content.canonical", "canonical",
			model.SeverityLow, 5, model.FindingPass, "canonical が設定されています", "canonical: "+clip(d.Canonical, 160)))
	} else {
		out = append(out, mk(model.CategoryContent, "content.canonical", "canonical",
			model.SeverityLow, 5, model.FindingWarn, "canonical がありません",
			"重複URLの評価分散を防ぐために推奨されます"))
	}

	ogTitle := d.OG["og:title"]
	ogImage := d.OG["og:image"]
	switch {
	case ogTitle != "" && ogImage != "":
		out = append(out, mk(model.CategoryContent, "content.og", "OGP",
			model.SeverityLow, 5, model.FindingPass, "og:title と og:image が設定されています", "og:title: "+ogTitle))
	case ogTitle != "" || ogImage != "":
		out = append(out, mk(model.CategoryContent, "content.og", "OGP",
			model.SeverityLow, 5, model.FindingWarn, "OGP の設定が一部不足しています",
			fmt.Sprintf("og:title=%q og:image=%q", ogTitle, ogImage)))
	default:
		out = append(out, mk(model.CategoryContent, "content.og", "OGP",
			model.SeverityLow, 5, model.FindingWarn, "OGP（og:title / og:image）がありません",
			"SNS で共有された際の見栄えに影響します"))
	}

	if len(d.JSONLD) > 0 {
		out = append(out, mk(model.CategoryContent, "content.structured_data", "構造化データ",
			model.SeverityInfo, 0, model.FindingPass,
			fmt.Sprintf("JSON-LD が %d 件あります", len(d.JSONLD)), clip(d.JSONLD[0], 200)))
	} else {
		out = append(out, mk(model.CategoryContent, "content.structured_data", "構造化データ",
			model.SeverityInfo, 0, model.FindingWarn, "JSON-LD の構造化データがありません",
			"リッチリザルトの対象にならない可能性があります"))
	}

	if jump := headingJump(d.Headings); jump != "" {
		out = append(out, mk(model.CategoryContent, "content.heading_order", "見出しの階層",
			model.SeverityLow, 5, model.FindingWarn, "見出しレベルが飛んでいます", jump))
	} else {
		out = append(out, mk(model.CategoryContent, "content.heading_order", "見出しの階層",
			model.SeverityLow, 5, model.FindingPass, "見出しの階層に飛びはありません", ""))
	}

	switch {
	case d.WordCount >= 300:
		out = append(out, mk(model.CategoryContent, "content.words", "本文の分量",
			model.SeverityLow, 5, model.FindingPass,
			fmt.Sprintf("本文は約 %d 語です", d.WordCount), ""))
	case d.WordCount >= 100:
		out = append(out, mk(model.CategoryContent, "content.words", "本文の分量",
			model.SeverityLow, 5, model.FindingWarn,
			fmt.Sprintf("本文は約 %d 語です（情報量が少なめ）", d.WordCount), ""))
	default:
		out = append(out, mk(model.CategoryContent, "content.words", "本文の分量",
			model.SeverityLow, 5, model.FindingFail,
			fmt.Sprintf("本文は約 %d 語です（極端に少ない）", d.WordCount),
			"JS で描画している場合は HTML に本文が含まれません"))
	}
	return out
}

func headingJump(hs []fetch.Heading) string {
	last := 0
	for _, h := range hs {
		if last > 0 && h.Level > last+1 {
			return fmt.Sprintf("h%d の後に h%d が現れています", last, h.Level)
		}
		last = h.Level
	}
	return ""
}

// checkAccessibility scores the checks that can be derived from static HTML.
func checkAccessibility(p *fetch.Page) []model.Finding {
	d := p.Doc
	if d == nil {
		return []model.Finding{mk(model.CategoryAccessibility, "a11y.html", "HTML 解析",
			model.SeverityLow, 1, model.FindingSkip, "HTML ではないため解析をスキップしました", p.ContentType)}
	}
	var out []model.Finding

	if d.Lang != "" {
		out = append(out, mk(model.CategoryAccessibility, "a11y.lang", "ページの言語",
			model.SeverityHigh, 30, model.FindingPass, "lang 属性があり、読み上げ言語が特定できます", "lang="+d.Lang))
	} else {
		out = append(out, mk(model.CategoryAccessibility, "a11y.lang", "ページの言語",
			model.SeverityHigh, 30, model.FindingFail, "html に lang がありません",
			"スクリーンリーダーが誤った言語で読み上げる可能性があります"))
	}

	var images, missingAlt int
	for _, img := range d.Images {
		if strings.TrimSpace(img.Src) == "" {
			continue
		}
		images++
		if !img.HasAlt {
			missingAlt++
		}
	}
	switch {
	case images == 0:
		out = append(out, mk(model.CategoryAccessibility, "a11y.img_alt", "画像の代替テキスト",
			model.SeverityMedium, 30, model.FindingSkip, "画像がありません", ""))
	case missingAlt == 0:
		out = append(out, mk(model.CategoryAccessibility, "a11y.img_alt", "画像の代替テキスト",
			model.SeverityMedium, 30, model.FindingPass,
			fmt.Sprintf("%d 枚すべてに alt があります", images), ""))
	default:
		ratio := float64(missingAlt) / float64(images)
		st := model.FindingWarn
		if ratio > 0.1 {
			st = model.FindingFail
		}
		out = append(out, mk(model.CategoryAccessibility, "a11y.img_alt", "画像の代替テキスト",
			model.SeverityMedium, 30, st,
			fmt.Sprintf("%d / %d 枚の画像に alt がありません", missingAlt, images),
			"alt は装飾画像なら空文字でも構いませんが、属性自体は必要です"))
	}

	if len(d.IFrames) == 0 {
		out = append(out, mk(model.CategoryAccessibility, "a11y.iframe_title", "iframe のタイトル",
			model.SeverityLow, 15, model.FindingSkip, "iframe がありません", ""))
	} else {
		missing := 0
		for _, f := range d.IFrames {
			if strings.TrimSpace(f.Title) == "" {
				missing++
			}
		}
		if missing == 0 {
			out = append(out, mk(model.CategoryAccessibility, "a11y.iframe_title", "iframe のタイトル",
				model.SeverityLow, 15, model.FindingPass, "すべての iframe に title があります", ""))
		} else {
			out = append(out, mk(model.CategoryAccessibility, "a11y.iframe_title", "iframe のタイトル",
				model.SeverityLow, 15, model.FindingWarn,
				fmt.Sprintf("%d / %d 個の iframe に title がありません", missing, len(d.IFrames)), ""))
		}
	}

	emptyLinks := 0
	for _, l := range d.Links {
		if strings.TrimSpace(l.Text) == "" && strings.TrimSpace(l.AriaLabel) == "" {
			emptyLinks++
		}
	}
	switch {
	case emptyLinks == 0 && len(d.Links) > 0:
		out = append(out, mk(model.CategoryAccessibility, "a11y.link_text", "リンクのテキスト",
			model.SeverityLow, 15, model.FindingPass,
			fmt.Sprintf("%d 個のリンクすべてにテキストがあります", len(d.Links)), ""))
	case emptyLinks == 0:
		out = append(out, mk(model.CategoryAccessibility, "a11y.link_text", "リンクのテキスト",
			model.SeverityLow, 15, model.FindingSkip, "リンクがありません", ""))
	default:
		out = append(out, mk(model.CategoryAccessibility, "a11y.link_text", "リンクのテキスト",
			model.SeverityLow, 15, model.FindingWarn,
			fmt.Sprintf("%d 個のリンクにテキストも aria-label もありません", emptyLinks),
			"アイコンのみのリンクは aria-label を付けてください"))
	}

	vp := strings.ToLower(d.Viewport)
	if strings.Contains(vp, "user-scalable=no") || strings.Contains(vp, "maximum-scale=1") {
		out = append(out, mk(model.CategoryAccessibility, "a11y.zoom", "ピンチズームの許可",
			model.SeverityMedium, 10, model.FindingFail,
			"ピンチズームが禁止されています（user-scalable=no / maximum-scale=1）", "viewport: "+d.Viewport))
	} else {
		out = append(out, mk(model.CategoryAccessibility, "a11y.zoom", "ピンチズームの許可",
			model.SeverityMedium, 10, model.FindingPass, "ピンチズームが許可されています", ""))
	}
	return out
}
