package veil

import (
	"net/netip"
	"strings"
	"time"
)

// Emails returns the detector of email addresses in ASCII with a dotted
// domain. It masks as [MaskEmail] does. Addresses with other scripts or quoted
// local parts are not found, of one with an unusual character such as "o'hara"
// only the part after it is, and file names such as icon@2x.png are found.
// The password and host of a URL such as smtp://app:pass@mail.example.com are
// not an address; [URLPasswords] covers them.
func Emails() Detector { return Detector{Kind: KindEmail, Find: findEmails, Mask: MaskEmail} }

func findEmails(text string, add func(start, end int)) {
	low := 0 // the local part cannot start before
	for i := 0; ; {
		j := strings.IndexByte(text[i:], '@')
		if j < 0 {
			return
		}
		at := i + j
		i = at + 1
		start := at
		for start > low && (isAlnum(text[start-1]) || strings.IndexByte("._%+-", text[start-1]) >= 0) {
			start--
		}
		end := domainEnd(text, at+1)
		if start < at && end > 0 && !inUserInfo(text, low, start) {
			add(start, end)
			i = end
		}
		low = i
	}
}

// domainEnd returns the end of the domain name at i, up to its last label of
// two or more letters, or 0 when there is none.
func domainEnd(text string, i int) int {
	end := 0
	for j := i; j < len(text) && (isAlnum(text[j]) || text[j] == '.' || text[j] == '-'); j++ {
		if text[j] == '.' && j > i {
			if e := skip(text, j+1, isLetter); e-j > 2 {
				end = e
			}
		}
	}
	return end
}

// inUserInfo reports whether the text before i, back to low, is the start of
// a URL up to its password, "scheme://user:".
func inUserInfo(text string, low, i int) bool {
	colon := false
	for p := i; p > low && !isSpace(text[p-1]); p-- {
		switch text[p-1] {
		case ':':
			colon = true
		case '/':
			return colon && strings.HasSuffix(text[:p], "://")
		}
	}
	return false
}

// ResidentIDs returns the detector of PRC resident identity numbers: 18
// characters whose region, date of birth and check character are valid. It
// masks as [MaskResidentID] does. Numbers of the 15-digit form used until
// 1999, which have no check digit, and numbers written with spaces are not
// found.
func ResidentIDs() Detector {
	return Detector{Kind: KindResidentID, Find: findResidentIDs, Mask: MaskResidentID}
}

func findResidentIDs(text string, add func(start, end int)) {
	for i := 0; i < len(text); i++ {
		if !isDigit(text[i]) {
			continue
		}
		start := i
		i = skip(text, i, isDigit)
		end := i
		if end-start == 17 && end < len(text) && text[end]|0x20 == 'x' && (end+1 == len(text) || !isDigit(text[end+1])) {
			end++
		}
		if end-start == 18 && validResidentID(text[start:end]) {
			add(start, end)
		}
	}
}

// validResidentID checks 17 digits followed by a digit or x.
func validResidentID(s string) bool {
	// Provinces have the codes 11 to 65, residents from Hong Kong, Macao and
	// Taiwan 81 to 83, and foreign permanent residents a 9 before a province.
	region := int(s[0]-'0')*10 + int(s[1]-'0')
	if region < 11 || region > 65 && region < 81 || region > 83 && region < 91 || region > 96 {
		return false
	}
	birth, err := time.Parse("20060102", s[6:14])
	if err != nil || birth.Year() < 1850 || birth.Year() > 2100 {
		return false
	}
	// ISO 7064 MOD 11-2.
	sum := 0
	for i := range 17 {
		sum = (sum + int(s[i]-'0')) * 2 % 11
	}
	check := s[17]
	if check == 'x' {
		check = 'X'
	}
	return check == "10X98765432"[sum]
}

// Cards returns the detector of bank card numbers: 13 to 19 digits, possibly
// in groups separated by single spaces or hyphens, with the prefix and length
// of a card network and a valid Luhn check digit. It masks as [MaskCard] does.
// One in ten other numbers with such a prefix and length passes the check, so
// order numbers and the like are sometimes found.
func Cards() Detector { return Detector{Kind: KindCard, Find: findCards, Mask: MaskCard} }

const maxCard = 19

func findCards(text string, add func(start, end int)) {
	for i := 0; i < len(text); {
		if !isDigit(text[i]) {
			i++
			continue
		}
		start := i
		i = skip(text, i, isDigit)
		// Skip decimals such as 0.4111111111111111 and phone numbers.
		if start > 0 && (text[start-1] == '+' || start > 1 && text[start-1] == '.' && isDigit(text[start-2])) {
			continue
		}
		if e := cardEnd(text, start); e > 0 {
			add(start, e)
			i = e
		}
	}
}

// cardEnd returns the end of the longest card number that starts with the
// group of digits at start and ends with one, or 0.
func cardEnd(text string, start int) int {
	var digits [maxCard]byte
	n, best := 0, 0
	for p := start; ; p++ {
		group := p
		for ; p < len(text) && isDigit(text[p]); p++ {
			if n == maxCard {
				return best
			}
			digits[n] = text[p]
			n++
		}
		decimal := p+1 < len(text) && text[p] == '.' && isDigit(text[p+1])
		if !decimal && (group == start || p-group >= 2) && network(digits[:n]) && luhn(digits[:n]) {
			best = p
		}
		if p-group < 4 || p+1 >= len(text) || text[p] != ' ' && text[p] != '-' || !isDigit(text[p+1]) {
			return best
		}
	}
}

// network reports whether a card network issues numbers with the length and
// prefix of digits.
func network(digits []byte) bool {
	n := len(digits)
	if n < 13 {
		return false
	}
	prefix := 0
	for _, c := range digits[:4] {
		prefix = prefix*10 + int(c-'0')
	}
	switch two := prefix / 100; {
	case two/10 == 4: // Visa; some Chinese debit cards have 17 or 18 digits
		return n == 13 || n >= 16
	case two >= 51 && two <= 55, prefix >= 2221 && prefix <= 2720: // Mastercard
		return n == 16
	case prefix >= 2200 && prefix <= 2204: // Mir
		return n >= 16
	case two == 34, two == 37: // American Express
		return n == 15
	case two == 30, two == 36, two == 38, two == 39: // Diners Club
		return n >= 14
	case two == 35: // JCB
		return n >= 16
	case two == 50, two >= 56 && two <= 69: // Maestro, Discover, UnionPay, RuPay
		return true
	case two == 81, two == 82, prefix == 9558: // UnionPay, RuPay, ICBC
		return n >= 16
	}
	return false
}

// luhn reports whether digits end with their Luhn check digit.
func luhn(digits []byte) bool {
	sum := 0
	for i, c := range digits {
		d := int(c - '0')
		if (len(digits)-i)%2 == 0 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}

// Phones returns the detector of phone numbers: international ones that start
// with "+", mainland China mobile numbers of 11 digits, with or without 86 in
// front, and mainland landline numbers with a hyphen after the area code. It
// masks as [MaskPhone] does.
//
// International numbers follow E.164: a "+", then up to 15 digits, the first
// not zero. To leave signed numbers alone, the detector also wants at least 8
// digits, exactly 11 for +1 and +7, and 11 to 13 for +86. Digits may be
// separated by a space, hyphen or dot, and parentheses. National numbers of
// other countries, such as (415) 555-0123, are not found, and other 11-digit
// numbers from 13000000000 to 19999999999 are.
func Phones() Detector { return Detector{Kind: KindPhone, Find: findPhones, Mask: MaskPhone} }

func findPhones(text string, add func(start, end int)) {
	for i := 0; i < len(text); {
		c := text[i]
		if c != '+' && !isDigit(c) {
			i++
			continue
		}
		end := 0
		if c == '+' {
			if i == 0 || !isAlnum(text[i-1]) && text[i-1] != '+' {
				end = internationalEnd(text, i+1)
			}
		} else {
			end = mainlandEnd(text, i)
		}
		switch {
		case end > 0:
			add(i, end)
			i = end
		case c == '+':
			i++
		default:
			i = skip(text, i, isDigit)
		}
	}
}

// internationalEnd returns the end of the number after a "+", or 0.
func internationalEnd(text string, i int) int {
	if i == len(text) || !isDigit(text[i]) || text[i] == '0' {
		return 0
	}
	least, most := 8, 15
	switch {
	case text[i] == '1', text[i] == '7':
		least, most = 11, 11
	case strings.HasPrefix(text[i:], "86"):
		least, most = 11, 13
	}
	digits, end := 0, 0
	for p := i; ; {
		e := p
		for e < len(text) && isDigit(text[e]) && e-p <= most {
			e++
		}
		if digits+e-p > most {
			break
		}
		digits += e - p
		end = e
		if digits >= 10 && p == i {
			break // written without separators
		}
		if p = phoneGroup(text, e); p == 0 {
			break
		}
	}
	if digits < least {
		return 0
	}
	return end
}

// phoneGroup returns the start of the group of digits that follows the
// separator at i, or 0.
func phoneGroup(text string, i int) int {
	e := i
	for e < len(text) && e-i < 3 && phoneSeparator(text[e]) {
		e++
	}
	if e == len(text) || !isDigit(text[e]) {
		return 0
	}
	switch text[i:e] {
	case " ", "-", ".", "(", ")", " (", ") ", "-(", ")-":
		return e
	}
	return 0
}

// mainlandEnd returns the end of the mainland China number that starts with
// the run of digits at i, or 0.
func mainlandEnd(text string, i int) int {
	e := skip(text, i, isDigit)
	run := text[i:e]
	switch len(run) {
	case 11, 13, 15:
		if mobilePrefix(run[len(run)-11:]) && strings.HasSuffix("0086", run[:len(run)-11]) {
			return e
		}
	case 3, 4:
		if e+1 >= len(text) || text[e] != '-' && text[e] != ' ' {
			return 0
		}
		sep := text[e]
		second := e + 1
		e = skip(text, second, isDigit)
		n := e - second
		if len(run) == 3 && mobilePrefix(run) {
			if n == 8 {
				return e
			}
			if n == 4 && e < len(text) && text[e] == sep {
				if end := skip(text, e+1, isDigit); end-e == 5 {
					return end
				}
			}
			return 0
		}
		area := len(run) == 3 && (run == "010" || run[:2] == "02") || len(run) == 4 && run[0] == '0' && run[1] >= '3'
		if area && sep == '-' && (n == 7 || n == 8) && text[second] >= '2' {
			return e
		}
	}
	return 0
}

func mobilePrefix(s string) bool { return s[0] == '1' && s[1] >= '3' }

// IPs returns the detector of IPv4 addresses in dotted decimal and of IPv6
// addresses, private and loopback ones included. It hides them completely.
// Version numbers with four parts, such as 1.2.3.4, are found unless a letter
// precedes them.
func IPs() Detector { return Detector{Kind: KindIP, Find: findIPs} }

func isIPv4(c byte) bool { return isDigit(c) || c == '.' }
func isIPv6(c byte) bool { return isDigit(c) || c|0x20 >= 'a' && c|0x20 <= 'f' || c == ':' || c == '.' }

func findIPs(text string, add func(start, end int)) {
	for i := 0; i < len(text); {
		if !isDigit(text[i]) || i > 0 && isAlnum(text[i-1]) {
			i++
			continue
		}
		start := i
		i = skip(text, i, isIPv4)
		end := i
		if text[end-1] == '.' {
			end--
		}
		if (i == len(text) || !isLetter(text[i])) && end-start <= len("255.255.255.255") && strings.Count(text[start:end], ".") == 3 {
			if a, err := netip.ParseAddr(text[start:end]); err == nil && a.Is4() {
				add(start, end)
			}
		}
	}
	for i := 0; i < len(text); {
		if !isIPv6(text[i]) {
			i++
			continue
		}
		start := i
		i = skip(text, i, isIPv6)
		if start > 0 && isWord(text[start-1]) {
			// The start belongs to a name, as in "src:fe80::1".
			start += strings.IndexByte(text[start:i], ':') + 1
			if text[start-1] != ':' {
				continue
			}
		}
		if strings.HasPrefix(text[start:i], ":") && !strings.HasPrefix(text[start:i], "::") {
			start++
		}
		if i < len(text) && isWord(text[i]) {
			continue
		}
		if n := ipv6(text[start:i]); n > 0 {
			add(start, start+n)
		}
	}
}

// ipv6 returns the length of the IPv6 address in s, which may have
// punctuation after it, or 0.
func ipv6(s string) int {
	s = strings.TrimSuffix(s, ".")
	if strings.HasSuffix(s, ":") && !strings.HasSuffix(s, "::") {
		s = s[:len(s)-1]
	}
	// Short forms and those without a digit are more likely slices, as in
	// x[1::2], or qualified names, as in Ada::Cafe.
	if len(s) > 45 || strings.Count(s, ":") < 2 || !strings.ContainsAny(s, "0123456789") || len(s) < 6 && s != "::1" {
		return 0
	}
	if _, err := netip.ParseAddr(s); err != nil {
		return 0
	}
	return len(s)
}
