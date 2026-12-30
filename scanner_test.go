package veil

import (
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// found lists what the detector finds in text as "value", in order.
func found(t *testing.T, d Detector, text string) []string {
	t.Helper()
	s, err := NewScanner(d)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, m := range s.Find(text) {
		if m.Kind != d.Kind {
			t.Errorf("kind %q, want %q", m.Kind, d.Kind)
		}
		out = append(out, text[m.Start:m.End])
	}
	return out
}

func TestDetectors(t *testing.T) {
	const pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----"
	key := strings.Repeat("a1", 20)
	type cases map[string][]string
	for _, tt := range []struct {
		detector Detector
		cases    cases
	}{
		{PrivateKeys(), cases{
			"a " + pem + " b " + pem: {pem, pem},
			"-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n-----END PGP PRIVATE KEY BLOCK-----.": {"-----BEGIN PGP PRIVATE KEY BLOCK-----\nx\n-----END PGP PRIVATE KEY BLOCK-----"},
			"x-----BEGIN PRIVATE KEY-----\ncut off":                                          {"-----BEGIN PRIVATE KEY-----\ncut off"},
			"-----BEGIN PRIVATE KEY----- -----END CERTIFICATE----- y":                        {"-----BEGIN PRIVATE KEY----- -----END CERTIFICATE----- y"},
			"-----BEGIN PUBLIC KEY-----\nx\n-----END PUBLIC KEY-----":                        nil,
			"-----BEGIN PRIVATE KEY":                                                         nil,
		}},
		{JWTs(), cases{
			"sent eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl here": {"eyJhbGciOi.eyJzdWIiOi.c2lnbmF0dXJl"},
			"eyJhbGciOi.eyJzdWIiOi. unsigned":              {"eyJhbGciOi.eyJzdWIiOi."},
			"eyJhbGciOi.eyJzdWIiOi.c2ln.":                  {"eyJhbGciOi.eyJzdWIiOi.c2ln"},
			"eyJhbGciOi..aXY.Y2lwaGVy.dGFn":                {"eyJhbGciOi..aXY.Y2lwaGVy.dGFn"},
			"eyJhbGciOi.a2V5.aXY.Y2lwaGVy.dGFn":            {"eyJhbGciOi.a2V5.aXY.Y2lwaGVy.dGFn"},
			"eyJx.eyJhbGciOi.eyJzdWIiOi.c2ln":              {"eyJhbGciOi.eyJzdWIiOi.c2ln"},
			"eyJhbGciOi.ab.cd":                             nil,
			"eyJhbGciOi":                                   nil,
			"eyJhbGciOi.eyJzdWIiOi":                        nil,
			"eyJhbGciOi..x":                                nil,
		}},
		{Credentials(), cases{
			"Authorization: Bearer abc.def-ghi_jkl": {"abc.def-ghi_jkl"},
			"BEARER\t abcdefgh, bearer 12345678":    {"abcdefgh", "12345678"},
			"curl Basic Zm9vOmJhcg==":               {"Zm9vOmJhcg=="},
			"a basic understanding of Basic auth":   nil,
			"bearer short":                          nil,
			"forbearer abcdefghijk":                 nil,
			"basicbearer abcdefghijk, basics, b":    nil,
			"bearer: abcdefghijk":                   nil,
		}},
		{APIKeys(), cases{
			"use sk-proj-abcdefghijklmnopqrstuvwx.":                                               {"sk-proj-abcdefghijklmnopqrstuvwx"},
			"key ghp_abcdefghijklmnopqrstuvwxyz0123, github_pat_11ABCDEFG0abcdefghijkl_xyz":       {"ghp_abcdefghijklmnopqrstuvwxyz0123", "github_pat_11ABCDEFG0abcdefghijkl_xyz"},
			"aws AKIAABCDEFGHIJKLMNOP ASIAABCDEFGHIJKLMNOP":                                       {"AKIAABCDEFGHIJKLMNOP", "ASIAABCDEFGHIJKLMNOP"},
			"AKIAABCDEFGHIJKLMNOPQ AKIAABCDEFGHIJKLMNO AKIAABCDEFGHIJKLMNOp AKIAabcdefghijklmnop": nil,
			"密钥sk_live_abcdefghijklmnop":                                                          {"sk_live_abcdefghijklmnop"},
			"task-sk-abc risk-abcdefghijklmnopqrstuvw":                                            nil,
			"AIza" + key: {"AIza" + key}, "LTAI" + key: {"LTAI" + key}, "AKID" + key: {"AKID" + key},
			"hf_" + key: {"hf_" + key}, "npm_" + key: {"npm_" + key}, "dop_v1_" + key: {"dop_v1_" + key},
			"SG." + key + "." + key: {"SG." + key + "." + key}, "ya29." + key: {"ya29." + key},
			"whsec_" + key + "==": {"whsec_" + key + "=="}, "GOCSPX-" + key: {"GOCSPX-" + key},
			"xoxb-1234567890-abc": {"xoxb-1234567890-abc"}, "pk_test_" + key: {"pk_test_" + key}, "rk-" + key: {"rk-" + key},
			"zz_" + key: nil,
		}},
		{URLPasswords(), cases{
			"postgres://app:s3cret@db.example.com/app":  {"s3cret"},
			"redis://:pw@h:6379/0 amqp://u:p@h":         {"pw", "p"},
			"https://u:p@ss@example.com/x@y":            {"p@ss"},
			`["redis://u:p@h","a@b"]`:                   {"p"},
			"smtp://ada@corp.example:pass@smtp.example": {"pass"},
			"https://example.com:8080/a@b":              nil,
			"https://ada@example.com":                   nil,
			"https://u:@h ://":                          nil,
			"no url":                                    nil,
		}},
		{Assignments(), cases{
			"?a=1&access_token=xyz&b=2":                   {"xyz"},
			"password=hunter2, next":                      {"hunter2"},
			`{"password": "x y", "n": 1}`:                 {"x y"},
			`{"client_secret":"a\"b\\"}`:                  {`a\"b\\`},
			`{"log":"{\"password\":\"a\\\"b\",\"x\":1}"}`: {`a\\\"b`},
			`{"msg":"password=abc\" foo"}`:                {`abc`},
			`{"msg":"token=abc\"}`:                        {`abc`},
			"--api-key: k1  Api Key = k2 apikey=k3":       {"k1", "k2", "k3"},
			"AWS_SECRET_ACCESS_KEY=abc/def+g":             {"abc/def+g"},
			"password: 'open till the end\nnext line":     {"open till the end"},
			"password: \"no end":                          {"no end"},
			"password := \"x1\"; password == 'x2'":        {"x1", "x2"},
			"'secret' => 'x3', token===y":                 {"x3", "==y"},
			"**Password:** p1 and **password**: p2":       {"p1", "p2"},
			"`token`: `t1`":                               {"t1"},
			"密码：密语123，口令=abc。密钥: k":                       {"密语123", "abc", "k"},
			"密碼：x":                                        nil,
			"Authorization: Token abc":                    {"abc"},
			`{"Authorization":"ApiKey abc def"}`:          {"abc def"},
			"authorization: raw":                          {"raw"},
			"authorization: raw ,":                        {"raw"},
			"authorization: ":                             nil,
			"token_count: 5 max_tokens=6 monkey=7 key=8":  nil,
			"password= &secret=\"\"":                      nil,
			"password= &x":                                nil,
			"password:":                                   nil,
			"=x : y":                                      nil,
			"Pwd=a;Passwd=b;passcode=c;passphrase=d;credential=e;credentials=f;signature=g;AccountKey=h": {"a", "b", "c", "d", "e", "f", "g", "h"},
		}},
		{Emails(), cases{
			"mail ada@example.com, bob.b+x@mail.example.co.uk.": {"ada@example.com", "bob.b+x@mail.example.co.uk"},
			"邮箱ada@example.com。":                                {"ada@example.com"},
			"mailto:ada@example.com2":                           {"ada@example.com"},
			"postgres://app:s3cret@db.example.com/app":          nil,
			"https://ada@example.com/a:b@example.com":           {"ada@example.com", "b@example.com"},
			"x:y://z ada@example.com":                           {"ada@example.com"},
			"@example.com a@b a@1.2 @@":                         nil,
			"a@.com":                                            nil,
			"a@b@example.com":                                   {"b@example.com"},
		}},
		{ResidentIDs(), cases{
			"身份证11010519491231002X。":                {"11010519491231002X"},
			"11010519491231002x 440308199901010012": {"11010519491231002x", "440308199901010012"},
			"110105194912310021":                    nil, // check digit
			"11010519491331002X":                    nil, // month
			"99010519491231002X":                    nil, // region
			"11010500011231002X":                    nil, // year
			"111010519491231002X":                   nil,
			"11010519491231002X1":                   nil,
			"11010519491231002":                     nil,
		}},
		{Cards(), cases{
			"card 4111 1111 1111 1111 exp 12/29":   {"4111 1111 1111 1111"},
			"4111-1111-1111-1111, 378282246310005": {"4111-1111-1111-1111", "378282246310005"},
			"卡号6222021234567890128":                {"6222021234567890128"},
			"5555555555554444 2223003122003222":    {"5555555555554444", "2223003122003222"},
			"3530111333300000 30569309025904":      {"3530111333300000", "30569309025904"},
			"2200000000000004 6011000990139424":    {"2200000000000004", "6011000990139424"},
			"3782 822463 10005":                    {"3782 822463 10005"},
			"1234 4111 1111 1111 1111":             {"4111 1111 1111 1111"},
			"4111111111111112":                     nil,
			"0.4111111111111111 +4111111111111111": nil,
			"4111111111111111.5":                   nil,
			"41111111111111111111 1111":            nil,
			"1111111111111117 7111111111111111":    nil,
			"4111 11 11":                           nil,
		}},
		{Phones(), cases{
			"+8613800138000 or +86 138-0013-8000":         {"+8613800138000", "+86 138-0013-8000"},
			"+1 (415) 555-0123 x5, +14155550123 7":        {"+1 (415) 555-0123", "+14155550123"},
			"+44 20 7946 0958.":                           {"+44 20 7946 0958"},
			"+852 9123 4567 12345":                        {"+852 9123 4567"},
			"手机13800138000，8613800138000 008613800138000": {"13800138000", "8613800138000", "008613800138000"},
			"138-0013-8000 138 0013 8000 138-00138000":    {"138-0013-8000", "138 0013 8000", "138-00138000"},
			"010-12345678 021-6234567 0571-88888888":      {"021-6234567", "0571-88888888"},
			"12800138000 138001380001 138-0013-80001":     nil,
			"138-0013 8000 138 001 138":                   nil,
			"+0123456789 +1415555012 +12 + 1+13800138":    nil,
			"+14155550123456 a+4420794609 ++4420794609":   nil,
			"+8613800 +": nil,
		}},
		{IPs(), cases{
			"from 10.0.0.1:8080, 192.168.1.255.":                                      {"10.0.0.1", "192.168.1.255"},
			"[2001:db8::1]:443 ::1 src:fe80::1: down":                                 {"2001:db8::1", "::1", "fe80::1"},
			"at :fe80::1, ::ffff:10.0.0.1.":                                           {"fe80::1", "::ffff:10.0.0.1"},
			"v1.2.3.4 1.2.3 1.2.3.4.5 256.1.1.1 1.2.3.4a":                             nil,
			"12:34:56 aa:bb:cc:dd:ee:ff std::vector Ada::Cafe x[1::2] :: x::1 g1:2:3": nil,
			"fe80::1z abcdefghij:1 " + strings.Repeat("1:", 40):                       nil,
		}},
	} {
		for text, want := range tt.cases {
			if got := found(t, tt.detector, text); !slices.Equal(got, want) {
				t.Errorf("%s in %q:\n got %q\nwant %q", tt.detector.Kind, text, got, want)
			}
		}
	}
}

func TestOTPAuthURI(t *testing.T) {
	const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"
	s, _ := NewScanner()
	for _, text := range []string{
		"scan otpauth://totp/Example:alice@example.com?issuer=Example&secret=" + secret,
		"otpauth://totp/Example:%20alice@example.com?secret=" + secret + "&algorithm=SHA256&digits=6",
		"otpauth://hotp/alice?SECRET=" + secret + "&counter=1.",
		`{"uri":"otpauth://totp/Example:alice?issuer=Example\u0026secret=` + secret + `"}`,
	} {
		got := s.Mask(text)
		if strings.Contains(got, secret[:8]) || !strings.Contains(strings.ToLower(got), "secret=[redacted:secret]") || !strings.Contains(got, "otpauth://") {
			t.Errorf("Mask(%q) = %q", text, got)
		}
	}
}

func TestScannerMask(t *testing.T) {
	s, err := NewScanner()
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"nothing here": "nothing here",
		"ada@example.com, 13800138000, 11010519491231002X, 4111 1111 1111 1111 from 10.0.0.1": "a***@example.com, 13*****8000, 1****************X, **** **** **** 1111 from [REDACTED:ip]",
		"postgres://app:s3cret@db.example.com/app":                                            "postgres://app:[REDACTED:password]@db.example.com/app",
		"password=ada@example.com":                                                            "password=[REDACTED:secret]", // equally long: the first detector
		"13800138000@example.com":                                                             "1***@example.com",           // the phone detector comes later
		"smtp://ada@corp.example:pass@smtp.example":                                           "smtp://a***@corp.example:[REDACTED:email]",
		"api_key=sk-proj-abcdefghijklmnopqrstuvwx":                                            "api_key=[REDACTED:api_key]",
		"Authorization: Bearer abc.def-ghi_jkl":                                               "Authorization: Bearer [REDACTED:credential]",
	} {
		if got := s.Mask(in); got != want {
			t.Errorf("Mask(%q)\n got %q\nwant %q", in, got, want)
		}
	}
	if got := s.Replace("to ada@example.com!", func(m Match) string { return fmt.Sprint(m) }); got != "to {email 3 18}!" {
		t.Errorf("Replace = %q", got)
	}
	if got := s.Find("nothing"); got != nil {
		t.Errorf("Find = %v", got)
	}
	var zero Scanner
	if got := zero.Mask("password=x"); got != "password=x" {
		t.Errorf("zero Scanner: %q", got)
	}
}

func TestNewScannerInvalid(t *testing.T) {
	find := func(string, func(int, int)) {}
	for _, d := range []Detector{
		{}, {Kind: "x"}, {Kind: "X", Find: find}, {Kind: "1x", Find: find}, {Kind: "a-b", Find: find},
		{Kind: strings.Repeat("a", 33), Find: find}, Regexp("x", nil),
	} {
		if _, err := NewScanner(Emails(), d); !errors.Is(err, ErrInvalid) {
			t.Errorf("NewScanner(%q) = %v", d.Kind, err)
		}
	}
}

func TestCustomDetectors(t *testing.T) {
	order := Regexp("order", regexp.MustCompile(`order (?:no\. (\d+)|#([A-Z]+))|ORD-\d+|x*`))
	if got := found(t, order, "order no. 17, order #AB, ORD-9"); !slices.Equal(got, []string{"17", "AB", "ORD-9"}) {
		t.Errorf("found %q", got)
	}
	odd := Detector{Kind: "odd", Find: func(text string, add func(int, int)) {
		add(-5, 1)
		add(4, 3)
		add(2, 2)
		add(len(text)-1, 1<<40)
		add(100, 200)
	}}
	if got := found(t, odd, "abcdefg"); !slices.Equal(got, []string{"a", "d", "g"}) {
		t.Errorf("found %q", got)
	}
}

// TestJoin compares Find with a reference that marks bytes one by one.
func TestJoin(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for range 3000 {
		n := 1 + rng.IntN(30)
		text := strings.Repeat("x", n)
		var detectors []Detector
		type span struct{ start, end, by int }
		var spans []span
		for by := range 1 + rng.IntN(4) {
			var own []span
			for range rng.IntN(4) {
				a, b := rng.IntN(n+1), rng.IntN(n+1)
				if a != b {
					own = append(own, span{min(a, b), max(a, b), by})
				}
			}
			spans = append(spans, own...)
			detectors = append(detectors, Detector{Kind: string(rune('a' + by)), Mask: func(string) string { return "~" },
				Find: func(_ string, add func(int, int)) {
					for _, s := range own {
						add(s.start, s.end)
					}
				}})
		}
		s, err := NewScanner(detectors...)
		if err != nil {
			t.Fatal(err)
		}
		// linked[i] reports that bytes i and i+1 are in one span.
		covered, linked := make([]bool, n), make([]bool, n)
		for _, s := range spans {
			for i := s.start; i < s.end; i++ {
				covered[i] = true
				linked[i] = linked[i] || i+1 < s.end
			}
		}
		var want []Match
		var masked strings.Builder
		for i := 0; i < n; i++ {
			if !covered[i] {
				masked.WriteByte('x')
				continue
			}
			start := i
			for linked[i] {
				i++
			}
			best, first := span{by: 99}, 99
			for _, s := range spans {
				if s.start < start || s.end > i+1 {
					continue
				}
				first = min(first, s.by)
				if d := (s.end - s.start) - (best.end - best.start); d > 0 || d == 0 && s.by < best.by {
					best = s
				}
			}
			kind := string(rune('a' + best.by))
			want = append(want, Match{kind, start, i + 1})
			if best.end-best.start == i+1-start && first == best.by {
				masked.WriteByte('~')
			} else {
				masked.WriteString("[REDACTED:" + kind + "]")
			}
		}
		if got := s.Find(text); !slices.Equal(got, want) {
			t.Fatalf("spans %v: got %v, want %v", spans, got, want)
		}
		if got := s.Mask(text); got != masked.String() {
			t.Fatalf("spans %v: masked %q, want %q", spans, got, masked.String())
		}
	}
}

// TestResidentIDReference checks the check character against the weights that
// GB 11643-1999 lists.
func TestResidentIDReference(t *testing.T) {
	weights := []int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
	regions := map[string]bool{"11": true, "65": true, "83": true, "91": true, "10": false, "66": false, "84": false, "97": false}
	for range 500 {
		for region, valid := range regions {
			id := fmt.Sprintf("%s%04d19%02d0%d%02d%03d", region, rand.IntN(10000), rand.IntN(100), 1+rand.IntN(9), 1+rand.IntN(28), rand.IntN(1000))
			sum := 0
			for i, w := range weights {
				sum += w * int(id[i]-'0')
			}
			check := strings.Split("1 0 X 9 8 7 6 5 4 3 2", " ")[sum%11]
			for _, c := range []string{"0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "X"} {
				if got := validResidentID(id + c); got != (valid && c == check) {
					t.Fatalf("validResidentID(%s) = %v", id+c, got)
				}
			}
		}
	}
}

func TestLuhnReference(t *testing.T) {
	for range 2000 {
		digits := make([]byte, 13+rand.IntN(7))
		for i := range digits {
			digits[i] = byte('0' + rand.IntN(10))
		}
		valid := 0
		for c := byte('0'); c <= '9'; c++ {
			digits[len(digits)-1] = c
			if luhn(digits) {
				valid++
			}
		}
		if valid != 1 {
			t.Fatalf("%s: %d valid check digits", digits[:len(digits)-1], valid)
		}
	}
}

// references are regular expressions in common use for the same kinds. veil
// must hide every secret they do.
var references = []struct {
	name string
	re   *regexp.Regexp
	// secret returns the part of a match that must be hidden.
	secret func(m string) (start, end int)
}{
	{"private key", regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)`), all},
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`), func(m string) (int, int) {
		// A dot at the end, before an empty signature, is no secret.
		return 0, len(strings.TrimRight(m, "."))
	}},
	{"bearer", regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}`), func(m string) (int, int) {
		return len(m) - len(strings.TrimLeft(m[6:], " \t\r\n\f")), len(m)
	}},
	{"api key", regexp.MustCompile(`\b(?:sk|rk|pk)[-_](?:live_|test_|proj-|ant-)?[A-Za-z0-9_-]{16,}` +
		`|\bgh[pousr]_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}` +
		`|\bxox[abprs]-[A-Za-z0-9-]{10,}|\bA(?:KIA|SIA)[0-9A-Z]{16}\b` +
		`|\bAIza[0-9A-Za-z_-]{30,}|\bglpat-[A-Za-z0-9_-]{20,}`), all},
	{"assignment", regexp.MustCompile(`(?i)\b[a-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|credential|private[_-]?key)["']?\s*[=:]\s*["']?[^\s"'&,;}]+`),
		func(m string) (int, int) {
			i := strings.IndexAny(m, "=:")
			start := i + 1 + len(m[i+1:]) - len(strings.TrimLeft(m[i+1:], " \t\r\n\f\"'\\=>"))
			return start, max(start, len(strings.TrimRight(m, `\`)))
		}},
	{"url password", regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^\s:/@]*:[^\s/@]+@`), func(m string) (int, int) {
		i := strings.Index(m, "://") + 3
		return i + strings.IndexByte(m[i:], ':') + 1, len(m) - 1
	}},
	{"email", regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`), func(m string) (int, int) {
		return 0, strings.IndexByte(m, '@')
	}},
}

func all(m string) (int, int) { return 0, len(m) }

func checkCovers(t *testing.T, text string) {
	t.Helper()
	// Runes that end or decorate values for veil but not for the reference,
	// and two that (?i) folds to ASCII letters.
	if strings.ContainsAny(text, "*`ſK，。；、！？\u3000") {
		return
	}
	hidden := make([]bool, len(text))
	for _, m := range defaultScanner().Find(text) {
		for i := m.Start; i < m.End; i++ {
			hidden[i] = true
		}
	}
	for _, ref := range references {
		for _, loc := range ref.re.FindAllStringIndex(text, -1) {
			start, end := ref.secret(text[loc[0]:loc[1]])
			for i := loc[0] + start; i < loc[0]+end; i++ {
				if !hidden[i] {
					t.Fatalf("%s: byte %d of %q in %q is not hidden", ref.name, i, text[loc[0]:loc[1]], text)
				}
			}
		}
	}
}

// pieces are fragments that make detectors meet at odd places.
var pieces = []string{
	"password", "Token", "api_key", "secret", "authorization", "=", ":", "：", " ", "\n", "\t", `"`, "'", `\`, "&", ",", ";", "}",
	"bearer ", "Basic ", "Zm9vOmJhcg==", "eyJhbGciOi", ".", "eyJzdWIi", "sk-", "abcdefghijklmnop", "AKIAABCDEFGHIJKLMNOP",
	"://", "postgres://app:", "@", "@example.com", "ada", "/", "-", "_", "+", "+86", "138", "13800138000", "0013", "8000",
	"4111", "1111", "11010519491231002X", "10.0.0.1", "fe80::1", "-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----",
	"密码", "é", "\xff", "[", "]", "[EMAIL_1]", "[SECRET_1]", "[LITERAL_1]", "[PHONE_", "EMAIL_1]", "[[", "1", "2", "=>", "x", "(", ")", "#", "?", ">",
}

func randomText(rng *rand.Rand, n int) string {
	var b strings.Builder
	for range rng.IntN(n) {
		b.WriteString(pieces[rng.IntN(len(pieces))])
	}
	return b.String()
}

func TestCoversReferences(t *testing.T) {
	rng := rand.New(rand.NewPCG(3, 4))
	for range 30000 {
		checkCovers(t, randomText(rng, 16))
	}
}

func FuzzCovers(f *testing.F) {
	f.Add(`{"password": "x"} token=y&z postgres://a:b@c.de/ Bearer abcdefghij`)
	f.Add("x://a:b@c@d.ef sk-abcdefghijklmnopqrst eyJabcd.eyJabcd.x secret:=\"v")
	f.Add("eyJabcd.abcdd.eycd.eyJabcdd.eyJa.")
	f.Fuzz(checkCovers)
}

// FuzzFind checks that matches are in order, apart and inside the text, and
// that masked text shows no secret that Find located.
func FuzzFind(f *testing.F) {
	f.Add("ada@example.com 13800138000 11010519491231002X 4111 1111 1111 1111 fe80::1 10.0.0.1")
	f.Add("-----BEGIN PRIVATE KEY----- password=\"\\\" :: ://: +1 (")
	f.Fuzz(func(t *testing.T, text string) {
		s := defaultScanner()
		last := 0
		for _, m := range s.Find(text) {
			if m.Start < last || m.End <= m.Start || m.End > len(text) || !validKind(m.Kind) {
				t.Fatalf("match %+v after %d in %q", m, last, text)
			}
			last = m.End
			for _, d := range append(Secrets(), Personal()...) {
				v := text[m.Start:m.End]
				if d.Kind == m.Kind && d.Mask != nil && d.Mask(v) == v {
					t.Fatalf("%s mask returned %q", d.Kind, v)
				}
			}
		}
		_ = s.Mask(text)
	})
}

// TestLinear scans texts made to provoke repeated work. A quadratic scan of
// them would take many times as long as all other tests.
func TestLinear(t *testing.T) {
	s := defaultScanner()
	for _, piece := range []string{
		"a", "1", "1 ", "1111 ", "4111-", ":", "::", "1:", "1.", "@", "a@", "a.", "+1", "+1 (", "[", "[EMAIL_", "\\", "\"", "password=\"",
		"password: ", "password=\\\"", "token", "b", "bearer ", "basic a", "sk-", "eyJ", "eyJa.", "eyJabcde.", "://", "://a:", "-----BEGIN ",
		"-----BEGIN PRIVATE KEY-----", "-----END ", " ", "authorization: ", "authorization=a", "*", "=", "AKIA", "1111 1", "x://a:b@",
	} {
		text := strings.Repeat(piece, 1<<17/len(piece))
		s.Find(text)
		session := NewSession(s)
		if got := session.Restore(session.Protect(text)); got != text {
			t.Errorf("round trip of repeated %q differs", piece)
		}
	}
}

// TestJWTsLinear bounds the time for text that starts a token again and again
// without finishing one. It takes milliseconds; a scan that reads on to the
// end of the text from each start takes half a minute.
func TestJWTsLinear(t *testing.T) {
	for _, piece := range []string{"eyJaaaa.a.", "eyJaaaa.abc.", "eyJaaaa..a.", "eyJa.eyJaaaa.b."} {
		text := strings.Repeat(piece, 1<<20/len(piece))
		done := make(chan struct{})
		go func() {
			defer close(done)
			JWTs().Find(text, func(start, end int) {})
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("still scanning 1 MiB of repeated %q after 5 seconds", piece)
		}
	}
}
