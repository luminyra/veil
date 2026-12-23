package veil

import (
	"encoding/base64"
	"strings"
	"unicode/utf8"
)

func isDigit(c byte) bool  { return '0' <= c && c <= '9' }
func isLetter(c byte) bool { return 'a' <= c|0x20 && c|0x20 <= 'z' }
func isAlnum(c byte) bool  { return isDigit(c) || isLetter(c) }
func isWord(c byte) bool   { return isAlnum(c) || c == '_' }
func isSpace(c byte) bool  { return c == ' ' || '\t' <= c && c <= '\r' && c != '\v' }
func isQuote(c byte) bool  { return c == '"' || c == '\'' || c == '`' }

// isToken reports whether c occurs in base64url text.
func isToken(c byte) bool { return isWord(c) || c == '-' }

// skip returns the index of the first byte of text from i on that is not in
// class.
func skip(text string, i int, class func(byte) bool) int {
	for i < len(text) && class(text[i]) {
		i++
	}
	return i
}

// PrivateKeys returns the detector of PEM-encoded private keys, PGP private
// key blocks included. A key whose end is missing extends to the end of the
// text. A key body without its BEGIN line is not found.
func PrivateKeys() Detector { return Detector{Kind: KindPrivateKey, Find: findPrivateKeys} }

func findPrivateKeys(text string, add func(start, end int)) {
	const begin, end = "-----BEGIN ", "-----END "
	for i := 0; ; {
		j := strings.Index(text[i:], begin)
		if j < 0 {
			return
		}
		start := i + j
		i = pemLabel(text, start+len(begin))
		if i < 0 {
			i = start + len(begin)
			continue
		}
		for {
			j = strings.Index(text[i:], end)
			if j < 0 {
				add(start, len(text))
				return
			}
			i += j + len(end)
			if e := pemLabel(text, i); e >= 0 {
				i = e
				break
			}
		}
		add(start, i)
	}
}

// pemLabel returns the index after the "-----" that ends the label of a
// private key at i, or -1 when there is no such label.
func pemLabel(text string, i int) int {
	e := skip(text, i, func(c byte) bool { return 'A' <= c && c <= 'Z' || isDigit(c) || c == ' ' })
	label := strings.TrimSuffix(text[i:e], " BLOCK")
	if !strings.HasSuffix(label, "PRIVATE KEY") || !strings.HasPrefix(text[e:], "-----") {
		return -1
	}
	return e + len("-----")
}

// JWTs returns the detector of JSON Web Tokens: dotted base64url text whose
// first part starts with "eyJ", the encoding of `{"`. It finds signed,
// unsigned and encrypted tokens and does not decode them.
func JWTs() Detector { return Detector{Kind: KindJWT, Find: findJWTs} }

func findJWTs(text string, add func(start, end int)) {
	for i := 0; ; {
		j := strings.Index(text[i:], "eyJ")
		if j < 0 {
			return
		}
		start := i + j
		i = skip(text, start, isToken)
		if i-start < 7 || i == len(text) || text[i] != '.' {
			continue
		}
		second := i + 1
		e := skip(text, second, isToken)
		if e == len(text) || text[e] != '.' {
			continue
		}
		size := e - second
		if size > 0 && size < 4 {
			// No token, so reading its other parts would be repeated work
			// where many begin.
			continue
		}
		e = skip(text, e+1, isToken)
		parts := 3
		for e+1 < len(text) && text[e] == '.' && isToken(text[e+1]) {
			e = skip(text, e+1, isToken)
			parts++
		}
		// A directly encrypted token has five parts, of which the second
		// is empty.
		if size > 0 || parts == 5 {
			add(start, e)
			i = e
		}
	}
}

// Credentials returns the detector of what follows the words "Bearer" and
// "Basic", as in an Authorization header. The value is the credential without
// the word. After "Basic" it must be base64 of "user:password", so prose such
// as "basic understanding" is left alone; after "Bearer", any word of eight or
// more characters is taken, "bearer certificate" included.
func Credentials() Detector { return Detector{Kind: KindCredential, Find: findCredentials} }

func findCredentials(text string, add func(start, end int)) {
	for i := 0; i < len(text); i++ {
		if text[i]|0x20 != 'b' || i > 0 && isWord(text[i-1]) {
			continue
		}
		basic := foldPrefix(text[i:], "basic")
		e := i + len("basic")
		if !basic {
			if !foldPrefix(text[i:], "bearer") {
				continue
			}
			e = i + len("bearer")
		}
		start := skip(text, e, isSpace)
		if start == e {
			continue
		}
		end := skip(text, start, func(c byte) bool {
			return isToken(c) || c == '.' || c == '~' || c == '+' || c == '/' || c == '='
		})
		if end-start < 8 || basic && !basicCredential(text[start:end]) {
			i = e - 1
			continue
		}
		add(start, end)
		i = end - 1
	}
}

// foldPrefix reports whether s starts with prefix, which is lower-case ASCII
// letters, in any case.
func foldPrefix(s, prefix string) bool {
	if len(s) < len(prefix) {
		return false
	}
	for i := range len(prefix) {
		if s[i]|0x20 != prefix[i] {
			return false
		}
	}
	return true
}

func basicCredential(token string) bool {
	b, err := base64.RawStdEncoding.DecodeString(strings.TrimRight(token, "="))
	return err == nil && utf8.Valid(b) && strings.IndexByte(string(b), ':') > 0
}

// APIKeys returns the detector of keys with the well-known prefixes of common
// providers: OpenAI, Anthropic, Stripe and others with sk-, pk_ and rk_,
// GitHub, GitLab, Slack, AWS, Google, Alibaba Cloud, Tencent Cloud, Hugging
// Face, npm, PyPI, Docker, DigitalOcean, SendGrid, Shopify, Groq, xAI, Grafana
// and Standard Webhooks. It checks the prefix, the characters and a least
// length, so long hyphenated names that start with "sk-" are found too, and
// keys without a prefix of their own, such as AWS secret keys, are not.
func APIKeys() Detector { return Detector{Kind: KindAPIKey, Find: findAPIKeys} }

// apiKey is a key format: a prefix, then at least min characters of class.
type apiKey struct {
	prefix string
	min    int
	class  func(byte) bool
}

// apiKeyFormats holds the formats by the first letter of their prefix. It is
// never written to.
var apiKeyFormats = [128][]apiKey{
	's': {{"sk-", 16, isToken}, {"sk_", 16, isToken}, {"shpat_", 32, isAlnum}, {"shpss_", 32, isAlnum}},
	'r': {{"rk-", 16, isToken}, {"rk_", 16, isToken}},
	'p': {{"pk-", 16, isToken}, {"pk_", 16, isToken}, {"pypi-", 32, isToken}},
	'g': {
		{"ghp_", 20, isAlnum}, {"gho_", 20, isAlnum}, {"ghu_", 20, isAlnum}, {"ghs_", 20, isAlnum}, {"ghr_", 20, isAlnum},
		{"github_pat_", 20, isWord}, {"glpat-", 20, isToken}, {"gsk_", 32, isAlnum}, {"glsa_", 32, isWord},
	},
	'x': {
		{"xoxa-", 10, isSlack}, {"xoxb-", 10, isSlack}, {"xoxe-", 10, isSlack}, {"xoxp-", 10, isSlack},
		{"xoxr-", 10, isSlack}, {"xoxs-", 10, isSlack}, {"xapp-", 10, isSlack}, {"xai-", 32, isAlnum},
	},
	'h': {{"hf_", 30, isAlnum}},
	'n': {{"npm_", 30, isAlnum}},
	'd': {{"dop_v1_", 32, isAlnum}, {"dckr_pat_", 20, isToken}},
	'w': {{"whsec_", 16, func(c byte) bool { return isToken(c) || c == '+' || c == '/' || c == '=' }}},
	'y': {{"ya29.", 20, isToken}},
	'A': {{"AIza", 30, isToken}, {"AKID", 32, isAlnum}},
	'G': {{"GOCSPX-", 20, isToken}},
	'L': {{"LTAI", 12, isAlnum}},
	'S': {{"SG.", 40, func(c byte) bool { return isToken(c) || c == '.' }}},
}

func isSlack(c byte) bool { return isAlnum(c) || c == '-' }

func findAPIKeys(text string, add func(start, end int)) {
	for i := 0; i < len(text); i++ {
		if !isLetter(text[i]) || i > 0 && isWord(text[i-1]) {
			continue
		}
		if e := apiKeyEnd(text, i); e > 0 {
			add(i, e)
			i = e - 1
		}
	}
}

// apiKeyEnd returns the end of the key that starts at i, or 0.
func apiKeyEnd(text string, i int) int {
	rest := text[i:]
	if strings.HasPrefix(rest, "AKIA") || strings.HasPrefix(rest, "ASIA") {
		// AWS access key IDs have exactly 20 characters.
		if len(rest) < 20 || len(rest) > 20 && isWord(rest[20]) {
			return 0
		}
		for j := 4; j < 20; j++ {
			if !isDigit(rest[j]) && (rest[j] < 'A' || rest[j] > 'Z') {
				return 0
			}
		}
		return i + 20
	}
	for _, k := range apiKeyFormats[rest[0]] {
		if strings.HasPrefix(rest, k.prefix) {
			start := i + len(k.prefix)
			if e := skip(text, start, k.class); e-start >= k.min {
				return e
			}
		}
	}
	return 0
}

// URLPasswords returns the detector of the password in the user information
// of a URL, such as postgres://app:s3cret@db/app. A password may contain an
// unescaped "@", but one with an unescaped "/" is not found.
func URLPasswords() Detector { return Detector{Kind: KindPassword, Find: findURLPasswords} }

func findURLPasswords(text string, add func(start, end int)) {
	for i := 0; ; {
		j := strings.Index(text[i:], "://")
		if j < 0 {
			return
		}
		i += j + len("://")
		colon := skip(text, i, func(c byte) bool { return !isSpace(c) && c != '/' && c != ':' })
		if colon == len(text) || text[colon] != ':' {
			i = colon
			continue
		}
		at := -1
		for i = colon + 1; i < len(text) && !isSpace(text[i]) && text[i] != '/'; i++ {
			if text[i] == '@' && i > colon+1 {
				at = i
			}
			if at >= 0 && strings.IndexByte("\"'`<>,;&?#", text[i]) >= 0 {
				break // past the URL
			}
		}
		if at >= 0 {
			add(colon+1, at)
		}
		if text[i-1] == ':' {
			i-- // it may start the next "://"
		}
	}
}

// Assignments returns the detector of values assigned to a name that says
// they are secret, such as password=x, "client_secret": "x", --api-key: x,
// secret=x in the query of an otpauth:// URI, or 密码：x. The value is what is
// hidden, and the name stays. Names match by their end, in any case: password,
// passwd, pwd, passcode, passphrase, secret, token, credential, signature,
// authorization, and key after api, access, secret, private, signing,
// encryption, account, auth or master.
//
// A quoted value extends to its closing quote, or to the end of the line when
// there is none; any other, to a space, a quote, one of & , ; } or Chinese
// punctuation. The detector does not know what a value means: "password:
// required" and "unexpected token: end" are found as well. Secrets under other
// names, in XML elements or behind percent-encoded "=" are not.
func Assignments() Detector { return Detector{Kind: KindSecret, Find: findAssignments} }

func findAssignments(text string, add func(start, end int)) {
	for i := 0; i < len(text); {
		size := separator(text[i:])
		if size == 0 {
			i++
			continue
		}
		name := secretName(text[:i])
		i += size
		if name == notSecret {
			continue
		}
		// "==", "=>" and ":=" before a space or a quote are operators, and
		// asterisks before a space end bold Markdown.
		if e := skip(text, i, func(c byte) bool { return c == '=' || c == '>' }); e > i && (e == len(text) || isSpace(text[e]) || isQuote(text[e])) {
			i = e
		}
		if e := skip(text, i, func(c byte) bool { return c == '*' }); e > i && e < len(text) && isSpace(text[e]) {
			i = e
		}
		i = skip(text, i, isSpace)
		start, end, next := assignedValue(text, i, name == authorization)
		if start < end {
			add(start, end)
		}
		i = next
	}
}

// separator returns the length of the "=" or ":" that s starts with, in ASCII
// or full width, or 0.
func separator(s string) int {
	switch {
	case s[0] == '=' || s[0] == ':':
		return 1
	case s[0] == 0xEF && (strings.HasPrefix(s, "：") || strings.HasPrefix(s, "＝")):
		return len("：")
	}
	return 0
}

type nameKind int

const (
	notSecret nameKind = iota
	secretValue
	authorization
)

// secretName reports whether the name that text ends with, before spaces and
// a closing quote, says that its value is secret.
func secretName(text string) nameKind {
	k := len(text)
	for k > 0 && isSpace(text[k-1]) {
		k--
	}
	if k > 0 && isQuote(text[k-1]) {
		k--
		for k > 0 && text[k-1] == '\\' {
			k--
		}
	} else {
		for k > 0 && text[k-1] == '*' {
			k--
		}
	}
	text = text[:k]
	if text == "" {
		return notSecret
	}
	switch text[k-1] | 0x20 {
	case 'n':
		if foldSuffix(text, "authorization") {
			return authorization
		}
		return secretIf(foldSuffix(text, "token"))
	case 'd':
		return secretIf(foldSuffix(text, "password") || foldSuffix(text, "passwd") || foldSuffix(text, "pwd"))
	case 'e':
		return secretIf(foldSuffix(text, "passphrase") || foldSuffix(text, "passcode") || foldSuffix(text, "signature"))
	case 't':
		return secretIf(foldSuffix(text, "secret"))
	case 'l':
		return secretIf(foldSuffix(text, "credential"))
	case 's':
		return secretIf(foldSuffix(text, "credentials"))
	case 'y':
		if !foldSuffix(text, "key") {
			return notSecret
		}
		text = text[:k-len("key")]
		if n := len(text); n > 0 && strings.IndexByte("-_. ", text[n-1]) >= 0 {
			text = text[:n-1]
		}
		for _, word := range [...]string{"api", "access", "secret", "private", "signing", "encryption", "account", "auth", "master"} {
			if foldSuffix(text, word) {
				return secretValue
			}
		}
		return notSecret
	}
	for _, word := range [...]string{"密码", "口令", "密钥", "令牌"} {
		if strings.HasSuffix(text, word) {
			return secretValue
		}
	}
	return notSecret
}

func secretIf(ok bool) nameKind {
	if ok {
		return secretValue
	}
	return notSecret
}

func foldSuffix(s, suffix string) bool {
	return len(s) >= len(suffix) && foldPrefix(s[len(s)-len(suffix):], suffix)
}

// assignedValue returns the range of the value that starts at i, which is
// empty when there is none, and where to go on.
func assignedValue(text string, i int, auth bool) (start, end, next int) {
	open := skip(text, i, func(c byte) bool { return c == '\\' })
	if open < len(text) && isQuote(text[open]) {
		start = open + 1
		end, next = closingQuote(text, start, text[open], open-i)
		if auth {
			start = skipScheme(text[:end], start)
		}
		return start, end, next
	}
	if auth {
		i = skipScheme(text, i)
	}
	for end = i; end < len(text) && !endsValue(text[end:]); {
		end++
	}
	next = end
	if end < len(text) && isQuote(text[end]) {
		// The backslashes escape the quote after the value.
		for end > i && text[end-1] == '\\' {
			end--
		}
	}
	return i, end, next
}

// closingQuote finds the quote that closes a value opened by a quote after
// escapes backslashes. It returns the end of the value and of the quoted text.
// A missing quote ends the value with the line.
func closingQuote(text string, start int, quote byte, escapes int) (end, next int) {
	slashes := 0
	for i := start; i < len(text); i++ {
		switch text[i] {
		case '\n':
			return i, i
		case '\\':
			slashes++
			continue
		case quote:
			// Inside a quoted string the quotes of a nested one are escaped
			// as often as the opening one, and quotes in its value more often.
			if escapes == 0 && slashes%2 == 0 {
				return i, i + 1
			}
			if escapes > 0 && slashes <= escapes {
				return i - slashes, i + 1
			}
		}
		slashes = 0
	}
	return len(text), len(text)
}

// endsValue reports whether s, which is not empty, starts with a byte or
// punctuation mark that ends an unquoted value.
func endsValue(s string) bool {
	switch c := s[0]; {
	case isSpace(c), c == '"', c == '\'', c == '&', c == ',', c == ';', c == '}':
		return true
	case c == 0xE3, c == 0xEF:
		for _, mark := range [...]string{"，", "。", "；", "、", "！", "？", "\u3000"} {
			if strings.HasPrefix(s, mark) {
				return true
			}
		}
	}
	return false
}

// skipScheme returns the index of the credential after the authentication
// scheme at i, such as "Bearer", or i when there is no scheme.
func skipScheme(text string, i int) int {
	e := skip(text, i, isSlack)
	if e == i || e == len(text) || text[e] != ' ' {
		return i
	}
	start := skip(text, e, func(c byte) bool { return c == ' ' })
	if start == len(text) || endsValue(text[start:]) {
		return i
	}
	return start
}
