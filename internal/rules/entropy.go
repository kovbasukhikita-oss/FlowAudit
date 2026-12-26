package rules

import (
	"math"
	"strings"
)

var multiPartTLDs = map[string]struct{}{
	"co.uk":  {},
	"org.uk": {},
	"ac.uk":  {},
	"com.au": {},
	"co.jp":  {},
	"com.br": {},
}

// ShannonEntropy computes the Shannon information entropy in bits per byte over s.
func ShannonEntropy(s string) float64 {
	n := len(s)
	if n == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < n; i++ {
		counts[s[i]]++
	}
	invN := 1.0 / float64(n)
	var entropy float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) * invN
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// ExtractDNSParts splits an FQDN into its normalized leftmost subdomain payload
// (with dots removed for entropy calculation), its registrable base domain, and
// the maximum length of any individual subdomain label.
func ExtractDNSParts(fqdn string) (subClean string, baseDomain string, maxLabelLen int) {
	clean := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(fqdn), "."))
	if clean == "" {
		return "", "", 0
	}
	labels := strings.Split(clean, ".")
	for _, l := range labels {
		if len(l) > maxLabelLen {
			maxLabelLen = len(l)
		}
	}
	if len(labels) <= 2 {
		return "", clean, maxLabelLen
	}

	baseCount := 2
	lastTwo := labels[len(labels)-2] + "." + labels[len(labels)-1]
	if _, ok := multiPartTLDs[lastTwo]; ok && len(labels) >= 3 {
		baseCount = 3
	}

	baseDomain = strings.Join(labels[len(labels)-baseCount:], ".")
	subLabels := labels[:len(labels)-baseCount]
	maxLabelLen = 0
	for _, l := range subLabels {
		if len(l) > maxLabelLen {
			maxLabelLen = len(l)
		}
	}
	subClean = strings.Join(subLabels, "")
	return subClean, baseDomain, maxLabelLen
}
