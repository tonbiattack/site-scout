package diagnose

import (
	"math"
	"sort"

	"github.com/tonbiattack/site-scout/internal/model"
)

// ComputeScore turns findings into a 0-100 score plus the per-category
// breakdown that explains it.
//
// Rules (documented in README "スコアの算出根拠"):
//   - Only findings with Weight > 0 and a pass/warn/fail status participate.
//   - Within a category, score = 100 * (sum(pass) + 0.5*sum(warn)) / sum(weight).
//   - Skipped and errored checks are excluded instead of being counted as
//     failures, so a missing optional tool never lowers a score.
//   - The total is the weighted mean of the category scores using
//     model.CategoryWeight, restricted to categories that actually ran.
func ComputeScore(findings []model.Finding) (int, map[model.Category]int) {
	type acc struct{ num, den float64 }
	byCat := map[model.Category]*acc{}
	for _, f := range findings {
		if f.Weight <= 0 {
			continue
		}
		a := byCat[f.Category]
		if a == nil {
			a = &acc{}
			byCat[f.Category] = a
		}
		w := float64(f.Weight)
		switch f.Status {
		case model.FindingPass:
			a.num += w
			a.den += w
		case model.FindingWarn:
			a.num += w * 0.5
			a.den += w
		case model.FindingFail:
			a.den += w
		default:
			// skip/error: does not participate in the denominator.
		}
	}
	cats := make(map[model.Category]int, len(byCat))
	var totalWeight, weighted float64
	for cat, a := range byCat {
		if a.den == 0 {
			continue
		}
		s := int(math.Round(100 * a.num / a.den))
		cats[cat] = s
		cw := float64(model.CategoryWeight[cat])
		if cw == 0 {
			cw = 1
		}
		totalWeight += cw
		weighted += float64(s) * cw
	}
	if totalWeight == 0 {
		return 0, cats
	}
	return int(math.Round(weighted / totalWeight)), cats
}

// SortedCategories returns the categories present in findings, in display order.
func SortedCategories(findings []model.Finding) []model.Category {
	seen := map[model.Category]bool{}
	for _, f := range findings {
		seen[f.Category] = true
	}
	var out []model.Category
	for _, c := range model.CategoryOrder {
		if seen[c] {
			out = append(out, c)
		}
	}
	var extra []model.Category
	for c := range seen {
		known := false
		for _, k := range model.CategoryOrder {
			if k == c {
				known = true
				break
			}
		}
		if !known {
			extra = append(extra, c)
		}
	}
	sort.Slice(extra, func(i, j int) bool { return extra[i] < extra[j] })
	return append(out, extra...)
}
