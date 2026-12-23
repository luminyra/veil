package veil

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// ErrInvalid reports a detector, redaction rule or exported session that
// cannot be used. Test for it with [errors.Is].
var ErrInvalid = errors.New("veil: invalid")

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// The kinds of the built-in detectors.
const (
	KindPrivateKey = "private_key"
	KindJWT        = "jwt"
	KindCredential = "credential"
	KindAPIKey     = "api_key"
	KindPassword   = "password"
	KindSecret     = "secret"
	KindEmail      = "email"
	KindResidentID = "resident_id"
	KindCard       = "card"
	KindPhone      = "phone"
	KindIP         = "ip"
)

// Detector finds one kind of value in text. The built-in detectors come from
// functions such as [Emails]; make one from a regular expression with
// [Regexp], or fill in the fields. Change a field to adapt a built-in one:
//
//	d := veil.Emails()
//	d.Mask = func(string) string { return "[email]" }
type Detector struct {
	// Kind names what is found, in masked text ("[REDACTED:kind]") and in
	// placeholders ("[KIND_1]"). It consists of lower-case ASCII letters,
	// digits and underscores, starts with a letter and has at most 32
	// characters.
	Kind string
	// Find calls add with the byte offsets of each value in text. Empty
	// ranges are ignored, and offsets outside text are moved to its ends. It
	// must be safe for concurrent use and must not keep add.
	Find func(text string, add func(start, end int))
	// Mask returns what [Scanner.Mask] writes in place of a value. Nil
	// means "[REDACTED:kind]". It must not return the value itself.
	Mask func(value string) string
}

// Regexp returns a detector of the matches of re. When re has capturing
// groups, the value is the first group that took part in the match, so that
// the text around a value can be required without being hidden.
//
// Go regular expressions never backtrack, but a pattern that has to read far
// ahead to settle on a short match can take quadratic time over a whole text.
// Give repetitions an upper bound where input is untrusted.
func Regexp(kind string, re *regexp.Regexp) Detector {
	if re == nil {
		return Detector{Kind: kind} // NewScanner rejects it
	}
	return Detector{Kind: kind, Find: func(text string, add func(start, end int)) {
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			start, end := m[0], m[1]
			for g := 2; g < len(m); g += 2 {
				if m[g] >= 0 {
					start, end = m[g], m[g+1]
					break
				}
			}
			add(start, end)
		}
	}}
}

// Secrets returns the detectors of credentials, in the order [NewScanner]
// uses by default: [PrivateKeys], [JWTs], [Credentials], [APIKeys],
// [URLPasswords] and [Assignments].
func Secrets() []Detector {
	return []Detector{PrivateKeys(), JWTs(), Credentials(), APIKeys(), URLPasswords(), Assignments()}
}

// Personal returns the detectors of personal data, in the order [NewScanner]
// uses by default: [Emails], [ResidentIDs], [Cards], [Phones] and [IPs].
func Personal() []Detector {
	return []Detector{Emails(), ResidentIDs(), Cards(), Phones(), IPs()}
}

// Match is a value found in text. It holds offsets and not the value, so it
// is safe to log.
type Match struct {
	// Kind is the kind of the detector that found the value.
	Kind string
	// Start and End are byte offsets: the value is text[Start:End].
	Start, End int
}

// Scanner finds values in text with a list of detectors. It is immutable and
// safe for concurrent use. Make one with [NewScanner]; the zero Scanner finds
// nothing.
type Scanner struct {
	detectors []Detector
}

// NewScanner returns a scanner that runs detectors, or, when there are none,
// those of [Secrets] followed by those of [Personal]. The order matters only
// where detectors find the same text: the first one names it. It fails with
// [ErrInvalid] when a detector has no Find function or an unusable kind.
func NewScanner(detectors ...Detector) (*Scanner, error) {
	if len(detectors) == 0 {
		return defaultScanner(), nil
	}
	for i, d := range detectors {
		if !validKind(d.Kind) {
			return nil, invalidf("detector %d: kind %q", i, d.Kind)
		}
		if d.Find == nil {
			return nil, invalidf("detector %d: %s has nothing to find with", i, d.Kind)
		}
	}
	return &Scanner{slices.Clone(detectors)}, nil
}

func defaultScanner() *Scanner {
	return &Scanner{append(Secrets(), Personal()...)}
}

const maxKind = 32

func validKind(kind string) bool {
	if kind == "" || len(kind) > maxKind || kind[0] < 'a' || kind[0] > 'z' {
		return false
	}
	for i := range len(kind) {
		if c := kind[i]; c != '_' && !isDigit(c) && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

// Find returns the values in text in order of position. Matches of different
// detectors that overlap are joined into one that covers them all, with the
// kind of the longest, or of the first detector among equally long ones. No
// byte that a detector found is ever outside a match.
func (s *Scanner) Find(text string) []Match {
	hits := s.find(text)
	if len(hits) == 0 {
		return nil
	}
	matches := make([]Match, len(hits))
	for i, h := range hits {
		matches[i] = Match{Kind: s.detectors[h.by].Kind, Start: h.start, End: h.end}
	}
	return matches
}

// hit is a range of text found by detector number by. While hits are joined,
// longest is the length of the longest hit inside and first the lowest
// detector number.
type hit struct {
	start, end int
	by         int
	longest    int
	first      int
}

// whole reports whether h is what its own detector found and holds nothing
// that an earlier detector found. Only then may a mask that shows part of the
// value be used: it knows nothing of the other values inside.
func (h hit) whole() bool { return h.longest == h.end-h.start && h.first == h.by }

func (s *Scanner) find(text string) []hit {
	var hits []hit
	by := 0
	add := func(start, end int) { // one function for all detectors, as each is an allocation
		start, end = min(max(start, 0), len(text)), min(max(end, 0), len(text))
		if start > end {
			start, end = end, start
		}
		if start < end {
			hits = append(hits, hit{start, end, by, end - start, by})
		}
	}
	for by = range s.detectors {
		s.detectors[by].Find(text, add)
	}
	return join(hits)
}

// join sorts hits and joins those that overlap, in place.
func join(hits []hit) []hit {
	if len(hits) < 2 {
		return hits
	}
	slices.SortFunc(hits, func(a, b hit) int {
		return cmp.Or(cmp.Compare(a.start, b.start), cmp.Compare(a.by, b.by))
	})
	n := 0
	for _, h := range hits[1:] {
		last := &hits[n]
		if h.start >= last.end {
			n++
			hits[n] = h
			continue
		}
		if h.longest > last.longest || h.longest == last.longest && h.by < last.by {
			last.by, last.longest = h.by, h.longest
		}
		last.first = min(last.first, h.first)
		last.end = max(last.end, h.end)
	}
	return hits[:n+1]
}

// Mask returns text with each value replaced by what the Mask function of its
// detector returns, or by "[REDACTED:kind]". The built-in detectors of
// personal data mask as [MaskEmail], [MaskPhone], [MaskResidentID] and
// [MaskCard] do, except that IP addresses are hidden completely, as secrets
// are. Values that were joined, and values that hold one found by an earlier
// detector, are hidden completely too.
func (s *Scanner) Mask(text string) string {
	return rewrite(text, s.find(text), func(h hit) string {
		d := s.detectors[h.by]
		if d.Mask == nil || !h.whole() {
			return "[REDACTED:" + d.Kind + "]"
		}
		return d.Mask(text[h.start:h.end])
	})
}

// Replace returns text with each match replaced by what fn returns.
func (s *Scanner) Replace(text string, fn func(Match) string) string {
	return rewrite(text, s.find(text), func(h hit) string {
		return fn(Match{Kind: s.detectors[h.by].Kind, Start: h.start, End: h.end})
	})
}

func rewrite(text string, hits []hit, fn func(hit) string) string {
	if len(hits) == 0 {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	last := 0
	for _, h := range hits {
		b.WriteString(text[last:h.start])
		b.WriteString(fn(h))
		last = h.end
	}
	b.WriteString(text[last:])
	return b.String()
}
