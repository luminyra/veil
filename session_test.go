package veil

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"unicode/utf8"
)

func TestSession(t *testing.T) {
	s := NewSession(nil)
	in := "ada@example.com and bob@example.com, +14155550123; again ada@example.com. password=ada@example.com"
	want := "[EMAIL_1] and [EMAIL_2], [PHONE_1]; again [EMAIL_1]. password=[EMAIL_1]"
	if got := s.Protect(in); got != want {
		t.Errorf("Protect = %q", got)
	}
	if got := s.Restore(want); got != in {
		t.Errorf("Restore = %q", got)
	}
	if s.Len() != 3 {
		t.Errorf("Len = %d", s.Len())
	}
	// What a model altered or invented stays.
	for _, text := range []string{"[EMAIL_3]", "[email_1]", "EMAIL_1", "[EMAIL_01]", "[EMAIL_1", "[EMAIL_]", "[EMAIL 1]", "[]", "[", "[IP_1]", "[NAME_1]", `\[EMAIL\_1\]`} {
		if got := s.Restore(text); got != text {
			t.Errorf("Restore(%q) = %q", text, got)
		}
	}
	if got := s.Restore("[[EMAIL_1]][EMAIL_[EMAIL_2]"); got != "[ada@example.com][EMAIL_bob@example.com" {
		t.Errorf("Restore = %q", got)
	}
	reply := "[EMAIL_1] [EMAIL_9] [IP_1] [NAME_1] [EMAIL_9] [EMAIL_0] [LITERAL_1] [_1] [EMAIL_12345678901] [1]"
	if got := s.Unknown(reply); !slices.Equal(got, []string{"[EMAIL_9]", "[IP_1]", "[LITERAL_1]"}) {
		t.Errorf("Unknown = %q", got)
	}
}

func TestSessionLiterals(t *testing.T) {
	s := NewSession(nil)
	in := "I typed [EMAIL_1] and [STEP_1], my address is ada@example.com, [LITERAL_1] password=[PHONE_7]"
	got := s.Protect(in)
	if want := "I typed [LITERAL_1] and [STEP_1], my address is [EMAIL_1], [LITERAL_2] password=[SECRET_1]"; got != want {
		t.Errorf("Protect = %q", got)
	}
	if back := s.Restore(got); back != in {
		t.Errorf("Restore = %q", back)
	}
	// Protecting twice needs restoring twice.
	twice := s.Protect(got)
	if back := s.Restore(s.Restore(twice)); back != in {
		t.Errorf("twice = %q", back)
	}
}

func TestRestoreJSON(t *testing.T) {
	scanner, _ := NewScanner(Regexp("note", regexp.MustCompile(`(?s)<(.*?)>`)))
	s := NewSession(scanner)
	value := "say \"hi\"\\\n\t\x01 <&\u2028 \xff"
	value = strings.ReplaceAll(value, "<", "(")
	if got := s.Protect("<" + value + ">"); got != "<[NOTE_1]>" {
		t.Fatalf("Protect = %q", got)
	}
	args := `{"to":"[NOTE_1]","n":[1]}`
	for name, text := range map[string]string{
		"whole": s.RestoreJSON(args),
		"bytes": pushAll(s.StreamJSON(), splitBytes(args)),
	} {
		var v struct{ To string }
		if err := json.Unmarshal([]byte(text), &v); err != nil {
			t.Fatalf("%s: %v in %s", name, err, text)
		}
		if want := strings.ToValidUTF8(value, "\uFFFD"); v.To != want {
			t.Errorf("%s: %q, want %q", name, v.To, want)
		}
	}
}

func pushAll(r *Restorer, chunks []string) string {
	var b strings.Builder
	for _, c := range chunks {
		b.WriteString(r.Push(c))
	}
	b.WriteString(r.Flush())
	return b.String()
}

func splitBytes(s string) []string {
	chunks := make([]string, len(s))
	for i := range len(s) {
		chunks[i] = s[i : i+1]
	}
	return chunks
}

func randomSplit(rng *rand.Rand, s string) []string {
	var chunks []string
	for s != "" {
		n := rng.IntN(min(len(s), 9) + 1)
		chunks = append(chunks, s[:n])
		s = s[n:]
	}
	return chunks
}

// TestStreamEarly checks what each byte releases: everything that cannot
// become an issued placeholder any more.
func TestStreamEarly(t *testing.T) {
	s := NewSession(nil)
	for i := range 12 {
		s.Protect(fmt.Sprintf("user%d@example.com", i))
	}
	s.Protect("+14155550123")
	r := s.Stream()
	for _, step := range []struct{ push, want string }{
		{"Hi [", "Hi "},
		{"EMA", ""},
		{"IL_1", ""},
		{"]!", "user0@example.com!"},
		{"[EMAIL_12", ""},
		{"]", "user11@example.com"},
		{"[EMAIL_2", ""},
		{"0", "[EMAIL_20"}, // twelve were issued
		{"]", "]"},
		{"[EMAIL_0", "[EMAIL_0"},
		{"[EMAIL_x", "[EMAIL_x"},
		{"[T", "[T"}, // no kind starts with T
		{"[I", "[I"}, // no IP was issued
		{"[L", "[L"}, // nor a literal
		{"[[", "["},
		{"PHONE_1][PHONE", "+14155550123"},
		{"", ""},
		{"_11", "[PHONE_11"},
		{"[EMAIL_99999999999", "[EMAIL_99999999999"},
		{"[", ""},
	} {
		if got := r.Push(step.push); got != step.want {
			t.Errorf("Push(%q) = %q, want %q", step.push, got, step.want)
		}
	}
	if got := r.Flush(); got != "[" {
		t.Errorf("Flush = %q", got)
	}
	if got := r.Push("[EMAIL_1]") + r.Flush(); got != "user0@example.com" {
		t.Errorf("after Flush: %q", got)
	}
}

func checkSession(t *testing.T, s *Session, texts []string, rng *rand.Rand) {
	t.Helper()
	var protected []string
	for _, x := range texts {
		p := s.Protect(x)
		protected = append(protected, p)
		if again := s.Protect(x); again != p {
			t.Fatalf("Protect(%q) = %q, then %q", x, p, again)
		}
		if unknown := s.Unknown(p); unknown != nil {
			t.Fatalf("Protect(%q) = %q has unknown placeholders %q", x, p, unknown)
		}
	}
	imported, err := ImportSession(nil, s.Export())
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range protected {
		x := texts[i]
		if got := s.Restore(p); got != x {
			t.Fatalf("Restore(%q) = %q, want %q", p, got, x)
		}
		if got := imported.Restore(p); got != x {
			t.Fatalf("imported: Restore(%q) = %q, want %q", p, got, x)
		}
		if got := imported.Protect(x); got != p {
			t.Fatalf("imported: Protect(%q) = %q, want %q", x, got, p)
		}
		checkStream(t, s, p, rng)
		checkStream(t, s, x, rng) // text with fake placeholders
	}
}

func checkStream(t *testing.T, s *Session, text string, rng *rand.Rand) {
	t.Helper()
	longest := 0
	for p := range s.state().values {
		longest = max(longest, len(p))
	}
	for _, chunks := range [][]string{{text}, splitBytes(text), randomSplit(rng, text)} {
		if got, want := pushAll(s.StreamJSON(), chunks), s.RestoreJSON(text); got != want {
			t.Fatalf("StreamJSON of %q = %q, want %q", chunks, got, want)
		}
		r := s.Stream()
		var out strings.Builder
		for _, c := range chunks {
			out.WriteString(r.Push(c))
			if len(r.held) > 0 && len(r.held) >= longest {
				t.Fatalf("%q held back, longest placeholder has %d bytes", r.held, longest)
			}
		}
		out.WriteString(r.Flush())
		if got, want := out.String(), s.Restore(text); got != want {
			t.Fatalf("Stream of %q = %q, want %q", chunks, got, want)
		}
	}
}

func TestSessionRandom(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	for range 3000 {
		s := NewSession(nil)
		checkSession(t, s, []string{randomText(rng, 20), randomText(rng, 20), randomText(rng, 20)}, rng)
	}
}

func FuzzSession(f *testing.F) {
	f.Add("[EMAIL_1] ada@example.com [LITERAL_1", "password=[SECRET_1] [EMAIL_[EMAIL_1]]", uint64(1))
	f.Add("\xff[PHONE_1]\xff+14155550123", "token=\"\xff\"", uint64(2))
	f.Fuzz(func(t *testing.T, a, b string, seed uint64) {
		checkSession(t, NewSession(nil), []string{a, b}, rand.New(rand.NewPCG(seed, 0)))
	})
}

// FuzzStream restores arbitrary replies, which need not come from Protect.
func FuzzStream(f *testing.F) {
	f.Add("see [EMAIL_1], [EMAIL_10], [EMAIL_11], [EMAIL_1[EMAIL_2] and [A_1_1] [A_1]", uint64(1))
	kind := func(name, expr string) Detector { return Regexp(name, regexp.MustCompile(expr)) }
	scanner, err := NewScanner(Emails(), kind("a", `a\d`), kind("a_1", `b\d`), kind("a_", `c\d`))
	if err != nil {
		f.Fatal(err)
	}
	s := NewSession(scanner)
	for i := range 10 {
		s.Protect(fmt.Sprintf(`"%d\"@example.com %d@example.com a%d b%d c%d`, i, i, i, i, i))
	}
	f.Fuzz(func(t *testing.T, text string, seed uint64) {
		checkStream(t, s, text, rand.New(rand.NewPCG(seed, 0)))
	})
}

func TestSessionHidesValues(t *testing.T) {
	s := NewSession(nil)
	s.Protect("password=hunter2xyz")
	type inner struct{ Session Session }
	outer := struct {
		Pointer *Session
		Value   Session
		pointer *Session
		value   Session
		in      inner
		stream  *Restorer
	}{s, *s, s, *s, inner{*s}, s.Stream()}
	var out strings.Builder
	for _, v := range []any{s, *s, outer, &outer, s.Stream(), *s.Stream(), []any{s}, map[string]any{"s": *s}} {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d", "%T"} {
			fmt.Fprintf(&out, verb+"\n", v)
		}
		b, err := json.Marshal(v)
		if err != nil {
			t.Error(err)
		}
		out.Write(b)
		slog.New(slog.NewTextHandler(&out, nil)).Info("m", "v", v)
		slog.New(slog.NewJSONHandler(&out, nil)).Info("m", "v", v)
	}
	text := out.String()
	for _, leak := range []string{"hunter2xyz", fmt.Sprintf("%x", "hunter2xyz"), "aHVudGVyMnh5e", fmt.Sprint([]byte("hunter2xyz"))} {
		if strings.Contains(text, leak) {
			t.Errorf("output contains %q:\n%s", leak, text)
		}
	}
	if !strings.Contains(text, "veil.Session(1 values)") {
		t.Errorf("no description in:\n%s", text)
	}
	if got := (Session{}).String(); got != "veil.Session(0 values)" {
		t.Errorf("zero: %s", got)
	}
}

func TestExport(t *testing.T) {
	scanner, _ := NewScanner(Regexp("customer", regexp.MustCompile(`C\d+`)), Assignments())
	s := NewSession(scanner)
	in := "C17 C18 password=\xff\xfe"
	p := s.Protect(in)
	data := s.Export()

	other, err := ImportSession(scanner, data)
	if err != nil {
		t.Fatal(err)
	}
	if got := other.Restore(p); got != in {
		t.Errorf("Restore = %q", got)
	}
	if got := other.Protect("C19 C17"); got != "[CUSTOMER_3] [CUSTOMER_1]" {
		t.Errorf("Protect = %q", got)
	}
	// A scanner without the kind still keeps its placeholders apart.
	other, err = ImportSession(nil, data)
	if err != nil {
		t.Fatal(err)
	}
	if got := other.Protect("[CUSTOMER_1]"); got != "[LITERAL_1]" {
		t.Errorf("Protect = %q", got)
	}

	for _, bad := range []string{
		"", "{}", "[]", `{"version":2}`, `{"version":1,"kinds":[{"kind":"EMAIL"}]}`,
		`{"version":1,"kinds":[{"kind":"email","values":["YQ=="]},{"kind":"email","values":["Yg=="]}]}`,
		`{"version":1,"kinds":[{"kind":"email","values":["YQ==","YQ=="]}]}`,
		`{"version":1,"kinds":[{"kind":"email","values":[""]}]}`,
		`{"version":1,"kinds":[{"kind":"email","values":["hunter2"]}]}`,
		string(data) + "x",
	} {
		if _, err := ImportSession(nil, []byte(bad)); !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("ImportSession(%s) = %v", bad, err)
		}
	}
	if !bytes.Equal(s.Export(), data) {
		t.Error("Export is not stable")
	}
}

func TestSessionConcurrent(t *testing.T) {
	s := NewSession(nil)
	var wg sync.WaitGroup
	for g := range 8 {
		wg.Go(func() {
			r := s.Stream()
			for i := range 200 {
				in := fmt.Sprintf("user%d@example.com [EMAIL_%d]", (g+i)%50, i)
				p := s.Protect(in)
				if got := s.Restore(p); got != in {
					t.Errorf("Restore(%q) = %q", p, got)
				}
				if got := r.Push(p) + r.Flush(); got != in {
					t.Errorf("Push(%q) = %q", p, got)
				}
				s.Unknown(p)
				_ = s.String()
			}
			s.Export()
		})
	}
	wg.Wait()
	if s.Len() != 50+199 {
		t.Errorf("Len = %d", s.Len())
	}
}

func TestEscapeJSON(t *testing.T) {
	for range 500 {
		b := make([]byte, rand.IntN(12))
		for i := range b {
			b[i] = byte(rand.IntN(256))
		}
		var got string
		if err := json.Unmarshal([]byte(`"`+escapeJSON(string(b))+`"`), &got); err != nil {
			t.Fatalf("%q: %v", b, err)
		}
		if utf8.Valid(b) && got != string(b) {
			t.Fatalf("%q became %q", b, got)
		}
	}
}
