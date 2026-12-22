package veil

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Mask replaces the runes of s with "*", keeping the first and last given
// numbers of runes: Mask("13800138000", 3, 4) is "138****8000". When that
// would hide less than a third of s, everything is hidden, so a short value
// is never returned as it was. Negative numbers count as zero. The result
// has as many runes as s.
func Mask(s string, first, last int) string {
	n := utf8.RuneCountInString(s)
	first, last = min(max(first, 0), n), min(max(last, 0), n)
	hidden := n - first - last
	if hidden < 1 || 3*hidden < n {
		return strings.Repeat("*", n)
	}
	var b strings.Builder
	b.Grow(len(s))
	i := 0
	for _, r := range s {
		if i < first || i >= n-last {
			b.WriteRune(r)
		} else {
			b.WriteByte('*')
		}
		i++
	}
	return b.String()
}

// MaskEmail keeps the first character of the local part and the domain:
// "ada@example.com" becomes "a***@example.com". A local part of one character
// is hidden completely. Text that is not an address becomes "***", and an
// empty string stays empty.
func MaskEmail(s string) string {
	if s == "" {
		return ""
	}
	at := strings.LastIndexByte(s, '@')
	if at < 0 || !domainLike(s[at+1:]) {
		return "***"
	}
	r, n := utf8.DecodeRuneInString(s[:at])
	if n >= at || r == utf8.RuneError {
		return "***" + s[at:]
	}
	return s[:n] + "***" + s[at:]
}

// domainLike reports whether s holds only what a domain name can, letters of
// any script included, so that text after a stray "@" is not kept.
func domainLike(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(r rune) bool {
		return r == utf8.RuneError || r != '.' && r != '-' && !unicode.IsLetter(r) && !unicode.IsDigit(r) && !unicode.IsMark(r)
	})
}

// MaskPhone keeps the last four digits of a phone number and the first two,
// after the "+" of an international one: "+8613800138000" becomes
// "+86*******8000" and "13800138000" becomes "13*****8000". Spaces, hyphens,
// dots and parentheses stay. Of a number of up to ten characters only the
// last two digits stay, and of one of up to four, none. Anything that is not
// a phone number is hidden completely.
func MaskPhone(s string) string {
	n := 0 // digits, and the leading "+"
	for i := range len(s) {
		switch c := s[i]; {
		case isDigit(c), c == '+' && i == 0:
			n++
		case !phoneSeparator(c):
			return Mask(s, 0, 0)
		}
	}
	first, last := 0, 0
	switch {
	case n > 10:
		first, last = 2, 4
		if s[0] == '+' {
			first = 3
		}
	case n > 4:
		last = 2
	}
	return maskDigits(s, n, first, last)
}

func phoneSeparator(c byte) bool {
	return c == ' ' || c == '-' || c == '.' || c == '(' || c == ')'
}

// maskDigits hides the digits of s, and a "+", but the first and last given
// numbers of the n there are. Other bytes stay.
func maskDigits(s string, n, first, last int) string {
	b := []byte(s)
	i := 0
	for j, c := range b {
		if !isDigit(c) && c != '+' {
			continue
		}
		if i >= first && i < n-last {
			b[j] = '*'
		}
		i++
	}
	return string(b)
}

// MaskResidentID keeps the first and the last character of a PRC resident
// identity number of 18 or 15 characters. Anything else is hidden completely.
func MaskResidentID(s string) string {
	if len(s) != 18 && len(s) != 15 {
		return Mask(s, 0, 0)
	}
	for i := range len(s) {
		if !isDigit(s[i]) && (i != 17 || s[i]|0x20 != 'x') {
			return Mask(s, 0, 0)
		}
	}
	return Mask(s, 1, 1)
}

// MaskCard keeps the last four digits of a bank card number of 12 to 19
// digits, and the spaces and hyphens between them. Anything else is hidden
// completely.
func MaskCard(s string) string {
	n := 0
	for i := range len(s) {
		switch c := s[i]; {
		case isDigit(c):
			n++
		case c != ' ' && c != '-':
			return Mask(s, 0, 0)
		}
	}
	if n < 12 || n > 19 {
		return Mask(s, 0, 0)
	}
	return maskDigits(s, n, 0, 4)
}

// MaskToken shows a key or token as "****" and its last four characters, so
// that people can tell their keys apart. A token shorter than 16 characters
// shows as "****" alone. The result does not tell the length.
func MaskToken(s string) string {
	if s == "" {
		return ""
	}
	if utf8.RuneCountInString(s) < 16 || !utf8.ValidString(s) {
		return "****"
	}
	end := len(s)
	for range 4 {
		_, n := utf8.DecodeLastRuneInString(s[:end])
		end -= n
	}
	return "****" + s[end:]
}
