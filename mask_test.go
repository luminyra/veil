package veil

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestMask(t *testing.T) {
	for _, tt := range []struct {
		in          string
		first, last int
		want        string
	}{
		{"", 1, 1, ""},
		{"13800138000", 3, 4, "138****8000"},
		{"张三", 1, 0, "张*"},
		{"张", 1, 0, "*"},
		{"abcd", 2, 2, "****"},
		{"abcde", 2, 2, "*****"}, // one of five is less than a third
		{"abcdef", 2, 2, "ab**ef"},
		{"abc", -1, 9, "***"},
		{"abcdef", -5, 1, "*****f"},
		{"abc", 1 << 62, 1 << 62, "***"},
		{"\xffabcdef", 1, 1, "\uFFFD*****f"},
	} {
		if got := Mask(tt.in, tt.first, tt.last); got != tt.want {
			t.Errorf("Mask(%q, %d, %d) = %q, want %q", tt.in, tt.first, tt.last, got, tt.want)
		}
	}
}

func TestMaskKinds(t *testing.T) {
	for name, tt := range map[string]struct {
		mask  func(string) string
		cases map[string]string
	}{
		"email": {MaskEmail, map[string]string{
			"":                        "",
			"ada@example.com":         "a***@example.com",
			"李雷@example.cn":           "李***@example.cn",
			"a@example.com":           "***@example.com",
			"@example.com":            "***@example.com",
			"ada@例子.中国":               "a***@例子.中国",
			"a b@c@example.com":       "a***@example.com",
			"ada@":                    "***",
			"not an address":          "***",
			"ada@example.com, secret": "***",
			"\xffda@example.com":      "***@example.com",
			"ada@\xff":                "***",
		}},
		"phone": {MaskPhone, map[string]string{
			"":                  "",
			"+8613800138000":    "+86*******8000",
			"13800138000":       "13*****8000",
			"+86 138 0013 8000": "+86 *** **** 8000",
			"+1 (415) 555-0123": "+1 (4**) ***-0123",
			"1234":              "****",
			"12345678":          "******78",
			"+123456789":        "********89",
			"010-1234":          "***-**34",
			"13800138000x":      "************",
			"1+3800138000":      "************",
			"电话":                "**",
		}},
		"resident_id": {MaskResidentID, map[string]string{
			"":                    "",
			"11010519491231002X":  "1****************X",
			"110105491231002":     "1*************2",
			"1101051949123100":    "****************",
			"11010519491231002Y":  "******************",
			"X10105194912310021":  "******************",
			"110105194912310021 ": "*******************",
		}},
		"card": {MaskCard, map[string]string{
			"":                          "",
			"4111111111111111":          "************1111",
			"4111 1111-1111 1111":       "**** ****-**** 1111",
			"41111111111":               "***********",
			"41111111111111111111":      "********************",
			"4111111111111111 exp 1/29": "*************************",
		}},
		"token": {MaskToken, map[string]string{
			"":                    "",
			"short":               "****",
			"fifteen-letters":     "****",
			"sk-abcdefghijklmnop": "****mnop",
			"令牌令牌令牌令牌令牌令牌令牌令牌":       "****令牌令牌",
			"abcdefghijklmnopqr\xff": "****",
		}},
	} {
		for in, want := range tt.cases {
			if got := tt.mask(in); got != want {
				t.Errorf("%s: mask(%q) = %q, want %q", name, in, got, want)
			}
		}
	}
}

// FuzzMask checks that no mask returns its input, unless the input has
// nothing to hide.
func FuzzMask(f *testing.F) {
	for _, s := range []string{"a@b.cc", "+1", "1", "12-3", "4111 1111 1111 1111", "11010519491231002X", "张三", "\xff@\xff"} {
		f.Add(s, 1, 1)
	}
	f.Fuzz(func(t *testing.T, s string, first, last int) {
		if s == "" || !utf8.ValidString(s) || strings.Contains(s, "*") {
			return
		}
		masked := map[string]string{
			"Mask":           Mask(s, first, last),
			"MaskResidentID": MaskResidentID(s),
			"MaskToken":      MaskToken(s),
			"MaskEmail":      MaskEmail(s),
		}
		if strings.ContainsAny(s, "0123456789") {
			masked["MaskPhone"] = MaskPhone(s)
			masked["MaskCard"] = MaskCard(s)
		}
		for name, got := range masked {
			if got == s {
				t.Errorf("%s(%q) returned its input", name, s)
			}
		}
		if n := utf8.RuneCountInString(s); utf8.RuneCountInString(masked["Mask"]) != n || strings.Count(masked["Mask"], "*")*3 < n {
			t.Errorf("Mask(%q, %d, %d) = %q", s, first, last, masked["Mask"])
		}
	})
}
