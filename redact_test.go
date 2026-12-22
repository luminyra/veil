package veil

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"
)

func newRedactor(t testing.TB, rules Rules) *Redactor {
	t.Helper()
	r, err := NewRedactor(rules)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestHidesKey(t *testing.T) {
	r := newRedactor(t, Rules{Keys: []string{"SSN", "next_page_token"}, Allow: []string{"page-token"}})
	for key, want := range map[string]bool{
		"password": true, "X-Api-Key": true, "refresh_token": true, "Set-Cookie": true, "client.secret": true,
		"idToken": true, "user_ssn": true, "token_count": false, "max_tokens": false, "user": false, "": false,
		"next_page_token": false, "Page Token": false,
	} {
		if got := r.HidesKey(key); got != want {
			t.Errorf("HidesKey(%q) = %v", key, got)
		}
	}
	r = newRedactor(t, Rules{NoDefaultKeys: true})
	if r.HidesKey("password") {
		t.Error("NoDefaultKeys kept password")
	}
	for _, bad := range []Rules{{Keys: []string{"--"}}, {Allow: []string{""}}, {Paths: []string{"a..b"}}, {Paths: []string{""}}} {
		if _, err := NewRedactor(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("NewRedactor(%+v) = %v", bad, err)
		}
	}
}

func TestRedactMap(t *testing.T) {
	r := newRedactor(t, Rules{
		Keys:  []string{"ssn"},
		Paths: []string{"req.headers.x-tenant", "items.*.price", "Top"},
		Allow: []string{"next_page_token"},
	})
	in := map[string]any{
		"user_ssn":        "123",
		"next_page_token": "abc",
		"Top":             1,
		"top":             nil,
		"req":             map[string]any{"headers": map[string]any{"x-tenant": "t", "x-other": "o", "Authorization": []any{"Bearer x"}}},
		"items":           []any{map[string]any{"a": map[string]any{"price": "9"}}, map[string]any{"price": "1"}},
		"note":            "write to ada@example.com",
		"n":               1.5,
		"ok":              true,
		"phone":           float64(13800138000),
		"num":             json.Number("13800138000"),
		"exp":             json.Number("1.3800138e10"),
		"small":           json.Number("0.13800138000"),
		"err":             errors.New("dial postgres://a:b@c"),
		"at":              time.Unix(0, 0).UTC(),
		"nilMap":          map[string]any(nil),
		"nilList":         []any(nil),
	}
	before := fmt.Sprintf("%#v", in)
	want := `map[Top:[REDACTED] at:1970-01-01 00:00:00 +0000 UTC err:dial postgres://a:[REDACTED:password]@c exp:13*****8000 ` +
		`items:[map[a:map[price:[REDACTED]]] map[price:1]] n:1.5 next_page_token:abc nilList:[] nilMap:map[] note:write to a***@example.com ` +
		`num:13*****8000 ok:true phone:13*****8000 req:map[headers:map[Authorization:[REDACTED] x-other:o x-tenant:[REDACTED]]] small:0.13800138000 top:<nil> user_ssn:[REDACTED]]`
	if got := fmt.Sprint(r.Redact(in)); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if got := fmt.Sprint(r.Redact[any](in)); got != want {
		t.Errorf("as any: %s", got)
	}
	if after := fmt.Sprintf("%#v", in); after != before {
		t.Errorf("input changed:\n%s\n%s", before, after)
	}
}

func TestRedactMapKeys(t *testing.T) {
	r := newRedactor(t, Rules{})
	in := map[string]any{"ada@example.com": 1, "amy@example.com": 2, "a***@example.com": 3, "abe@example.com": 4, "x": 5}
	want := map[string]any{"a***@example.com#2": 4, "a***@example.com#3": 1, "a***@example.com#4": 2, "a***@example.com": 3, "x": 5}
	if got := r.Redact(in); !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	type name string
	if got := r.Redact(map[name]int{"ada@example.com": 1, "x": 2}); !reflect.DeepEqual(got, map[name]int{"a***@example.com": 1, "x": 2}) {
		t.Errorf("got %v", got)
	}
	mixed := map[any]any{"ada@example.com": 1, name("b@example.com"): 2, 7: 3, 13800138000: 4, true: 5, [1]int{1}: 6, 1.5: 7, "token": 8}
	if got := r.Redact(mixed); !reflect.DeepEqual(got, map[any]any{"a***@example.com": 1, name("***@example.com"): 2, 7: 3, true: 5, 1.5: 7, "token": Redacted}) {
		t.Errorf("got %v", got)
	}
}

type base struct {
	ID    int
	Email string
}

type Public struct{ Note string }

type Node struct {
	Name string
	Next *Node
}

type label string

type account struct {
	base
	*Public
	sync.Mutex
	Name      string `json:"name"`
	Password  string
	Hash      label    `json:"password_hash_secret,omitempty"`
	Balance   int      `veil:"redact"`
	Typo      string   `veil:"emial"`
	Conf      string   `secret:"true"`
	PageToken string   `veil:"allow"`
	Mail      string   `veil:"email"`
	Phones    []string `veil:"phone"`
	ID18      *string  `veil:"resident_id"`
	Card      label    `veil:"card"`
	Key       string   `veil:"token"`
	CardCount int      `veil:"card"`
	NilMail   *string  `veil:"email"`
	Path      string   `json:"path"`
	Tokens    map[string]string
	Secret    *string
	NilSecret *string
	APISecret []byte
	AnySecret any
	RawSecret json.RawMessage
	NumSecret json.Number
	Raw       json.RawMessage
	Value     jsontext.Value
	NilRaw    json.RawMessage
	Text      []byte
	Binary    []byte
	Sum       [32]byte
	Tag4      [4]byte
	Pair      [2]string
	Number    json.Number
	PhoneNum  int64
	When      time.Time
	Request   uuid.UUID
	Any       any
	Err       error
	NilErr    error
	Stringer  fmt.Stringer
	Func      func()
	Chan      chan int
	Complex   complex128
	Flag      bool
	Skipped   string `json:"-"`
	hidden    string
}

func TestRedactStruct(t *testing.T) {
	r := newRedactor(t, Rules{Paths: []string{"path", "Note"}})
	id := uuid.New()
	when := time.Now()
	in := &account{
		base: base{7, "ada@example.com"}, Public: &Public{"n"}, Name: "Ada", Password: "p", Hash: "h", Balance: 5, Typo: "t", Conf: "c",
		PageToken: "next ada@example.com", Mail: "bob@example.com", Phones: []string{"+8613800138000"}, ID18: new("11010519491231002X"),
		Card: "4111111111111111", Key: "sk-abcdefghijklmnop", CardCount: 3, Path: "p",
		Tokens: map[string]string{"access_token": "a", "x": "password=y"}, Secret: new("s"), APISecret: []byte("s"), AnySecret: 5,
		RawSecret: json.RawMessage(`{"a":1}`), NumSecret: "12", Raw: json.RawMessage(`{"token":"x","n":12345678901234567890,"u":"<a>"}`),
		Value: jsontext.Value(`[1] 2`), Text: []byte("password=x"), Binary: []byte{0xff, 1}, Sum: [32]byte{0xff}, Tag4: [4]byte{'a', 'b', 'c', 'd'},
		Pair: [2]string{"ada@example.com", "x"}, Number: "13800138000", PhoneNum: 13800138000, When: when, Request: id,
		Any: []any{id, url.UserPassword("u", "p"), make(chan int), []byte{0xff}, label("ada@example.com"), &Node{Name: "10.0.0.1"}, struct{}{}, time.Second},
		Err: fmt.Errorf("for %s", "ada@example.com"), Stringer: when, Func: func() {}, Chan: make(chan int), Complex: 1i, Flag: true,
		Skipped: "ada@example.com", hidden: "h",
	}
	before := *in.ID18 + string(in.Text) + in.Phones[0] + in.Tokens["access_token"]
	out := r.Redact(in)

	if got := *in.ID18 + string(in.Text) + in.Phones[0] + in.Tokens["access_token"]; got != before {
		t.Errorf("input changed to %q", got)
	}
	list := out.Any.([]any)
	for _, c := range []struct {
		field     string
		got, want any
	}{
		{"ID", out.ID, 7}, {"Email", out.Email, "a***@example.com"}, {"Note", out.Note, Redacted}, {"Name", out.Name, "Ada"},
		{"Password", out.Password, Redacted}, {"Hash", out.Hash, label(Redacted)}, {"Balance", out.Balance, 0}, {"Typo", out.Typo, Redacted},
		{"Conf", out.Conf, Redacted}, {"PageToken", out.PageToken, "next a***@example.com"}, {"Mail", out.Mail, "b***@example.com"},
		{"Phones", out.Phones, []string{"+86*******8000"}}, {"ID18", *out.ID18, "1****************X"}, {"Card", out.Card, label("************1111")},
		{"Key", out.Key, "****mnop"}, {"CardCount", out.CardCount, 0}, {"NilMail", out.NilMail, (*string)(nil)}, {"Path", out.Path, Redacted},
		{"Tokens", out.Tokens, map[string]string{"access_token": Redacted, "x": "password=[REDACTED:secret]"}},
		{"Secret", *out.Secret, Redacted}, {"NilSecret", out.NilSecret, (*string)(nil)}, {"APISecret", string(out.APISecret), Redacted},
		{"AnySecret", out.AnySecret, Redacted}, {"RawSecret", string(out.RawSecret), `"[REDACTED]"`}, {"NumSecret", out.NumSecret, json.Number("")},
		{"Raw", string(out.Raw), `{"n":12345678901234567890,"token":"[REDACTED]","u":"<a>"}`}, {"Value", string(out.Value), `"[REDACTED]"`},
		{"NilRaw", out.NilRaw, json.RawMessage(nil)}, {"Text", string(out.Text), "password=[REDACTED:secret]"}, {"Binary", out.Binary, []byte(nil)},
		{"Sum", out.Sum, [32]byte{}}, {"Tag4", out.Tag4, [4]byte{'a', 'b', 'c', 'd'}}, {"Pair", out.Pair, [2]string{"a***@example.com", "x"}},
		{"Number", out.Number, json.Number("")}, {"PhoneNum", out.PhoneNum, int64(0)}, {"When", out.When, when}, {"Request", out.Request, id},
		{"Any uuid", list[0], id}, {"Any opaque", list[1], Redacted}, {"Any chan", list[2], Redacted}, {"Any binary", list[3], Redacted},
		{"Any label", list[4], label("a***@example.com")}, {"Any node", *list[5].(*Node), Node{Name: "[REDACTED:ip]"}}, {"Any empty", list[6], struct{}{}},
		{"Any duration", list[7], time.Second},
		{"Err", out.Err.Error(), "for a***@example.com"}, {"NilErr", out.NilErr, nil}, {"Stringer", out.Stringer, when},
		{"Func", out.Func == nil, true}, {"Chan", out.Chan, (chan int)(nil)}, {"Complex", out.Complex, 1i}, {"Flag", out.Flag, true},
		{"Skipped", out.Skipped, "a***@example.com"}, {"hidden", out.hidden, ""},
	} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s = %#v, want %#v", c.field, c.got, c.want)
		}
	}
}

type byteLike byte

type panicky struct{ Msg string }

func (p *panicky) Error() string { return p.Msg }

type unexportedPointer struct {
	*base
	X int
}

type custom interface{ Custom() }

type customValue struct{ A string }

func (customValue) Custom() {}

func TestRedactOddShapes(t *testing.T) {
	r := newRedactor(t, Rules{})
	if got := r.Redact(map[string]any{"f": 1e30, "raw": json.RawMessage("{} {}"), "bad": json.RawMessage("{")}); got["f"] != 1e30 ||
		string(got["raw"].(json.RawMessage)) != `"[REDACTED]"` || string(got["bad"].(json.RawMessage)) != `"[REDACTED]"` {
		t.Errorf("numbers and JSON: %v", got)
	}
	if got := r.Redact("mail ada@example.com"); got != "mail a***@example.com" {
		t.Errorf("string: %q", got)
	}
	if got := r.Redact[any](nil); got != nil {
		t.Errorf("nil: %v", got)
	}
	if got := r.Redact[error]((*panicky)(nil)); got.Error() != Redacted {
		t.Errorf("nil error: %v", got)
	}
	if got := r.Redact([]byteLike("password=x")); string(got) != "password=[REDACTED:secret]" {
		t.Errorf("named bytes: %q", got)
	}
	if got := r.Redact([12]byteLike{'1', '0', '.', '0', '.', '0', '.', '1'}); got != [12]byteLike{} {
		t.Errorf("byte array with an address: %v", got)
	}
	if got := r.Redact(unexportedPointer{&base{1, "x"}, 2}); got.base != nil || got.X != 2 {
		t.Errorf("unexported pointer: %v", got)
	}
	if got := r.Redact(struct{ *Public }{}); got.Public != nil {
		t.Errorf("nil embedded pointer: %v", got)
	}
	if got := r.Redact([]custom{customValue{"10.0.0.1"}, nil}); got[0] != (customValue{"[REDACTED:ip]"}) || got[1] != nil {
		t.Errorf("interface with methods: %v", got)
	}
	if got := r.Redact([]custom{struct{ customValue }{}}); got[0] == nil {
		t.Errorf("embedded in interface: %v", got)
	}
	// url.Userinfo has only unexported fields, so nothing else fits the slot.
	if got := r.Redact([]fmt.Stringer{url.User("ada")}); got[0] != nil {
		t.Errorf("opaque in interface with methods: %v", got)
	}
	if got := r.Redact(map[string]any{"c": make(chan int), "f": func() {}, "u": uint8(3), "s": []string{"10.0.0.1"}, "m": map[string][]int(nil)}); got["c"] != Redacted ||
		got["f"] != Redacted || got["u"] != uint8(3) || got["s"].([]string)[0] != "[REDACTED:ip]" || got["m"].(map[string][]int) != nil {
		t.Errorf("map: %v", got)
	}

	// A cycle ends.
	loop := &Node{Name: "10.0.0.1"}
	loop.Next = loop
	got, n := r.Redact(loop), 0
	for ; got != nil; got = got.Next {
		if n++; got.Name == "10.0.0.1" {
			t.Fatal("address deep in a cycle")
		}
	}
	if n == 0 || n > maxDepth {
		t.Errorf("cycle unrolled %d times", n)
	}
	self := map[string]any{"k": "10.0.0.1"}
	self["self"] = self
	if text := fmt.Sprint(r.Redact(self)); strings.Contains(text, "10.0.0.1") || !strings.Contains(text, Redacted) {
		t.Errorf("map in itself: %s", text)
	}
	// So does a value that doubles at every level.
	var wide any = "10.0.0.1"
	for range 60 {
		wide = []any{wide, wide}
	}
	_ = r.Redact(wide)
	type pair struct{ A, B any }
	wide = "x"
	for range 60 {
		wide = &pair{wide, wide}
	}
	_ = r.Redact(wide)
	type embedded struct{ Public }
	w := walker{r: r, nodes: maxNodes - 1}
	if got := w.value(reflect.ValueOf(embedded{Public{"x"}})).Interface(); got != (embedded{}) {
		t.Errorf("past the limit: %v", got)
	}
	w = walker{r: r, nodes: maxNodes}
	if got := w.maskWith(reflect.ValueOf("ada@example.com"), MaskEmail).String(); got != "" {
		t.Errorf("past the limit: %v", got)
	}
}

func TestRedactScanner(t *testing.T) {
	s, err := NewScanner(Secrets()...)
	if err != nil {
		t.Fatal(err)
	}
	r := newRedactor(t, Rules{Scanner: s})
	got := r.Redact(map[string]any{"a": "ada@example.com token=x"})
	if got["a"] != "ada@example.com token=[REDACTED:secret]" {
		t.Errorf("got %v", got)
	}
}

// secretLeaves puts marked secrets in places that must be hidden, whatever
// surrounds them.
func randomValue(rng *rand.Rand, depth int, marker string) any {
	kinds := 11
	if depth > 4 {
		kinds = 7
	}
	switch rng.IntN(kinds) {
	case 0:
		return "mail " + marker + "@example.com"
	case 1:
		return map[string]string{"api_key": marker, "x": "password=" + marker}
	case 2:
		return json.RawMessage(`{"token":"` + marker + `"}`)
	case 3:
		return errors.New("secret: " + marker)
	case 4:
		return struct {
			Password string
			private  string
		}{marker, marker}
	case 5:
		return []byte("https://u:" + marker + "@h")
	case 6:
		return rng.IntN(100)
	case 7:
		return []any{randomValue(rng, depth+1, marker), randomValue(rng, depth+1, marker)}
	case 8:
		return map[string]any{"a": randomValue(rng, depth+1, marker), "my-secret": randomValue(rng, depth+1, marker), "secret=" + marker: 1}
	case 9:
		return &struct{ V any }{randomValue(rng, depth+1, marker)}
	default:
		return map[any]any{1: randomValue(rng, depth+1, marker), "cookie": marker, struct{ S string }{marker}: 2}
	}
}

func TestRedactRandom(t *testing.T) {
	const marker = "qzqzqzqz"
	rng := rand.New(rand.NewPCG(7, 8))
	r := newRedactor(t, Rules{})
	dump := func(v any) string {
		var b strings.Builder
		var walk func(v reflect.Value)
		walk = func(v reflect.Value) {
			switch v.Kind() {
			case reflect.Interface, reflect.Pointer:
				if !v.IsNil() {
					walk(v.Elem())
				}
			case reflect.Map:
				for k, e := range v.Seq2() {
					walk(k)
					walk(e)
				}
			case reflect.Struct:
				for _, f := range v.Fields() {
					walk(f)
				}
			case reflect.Slice:
				if v.Type().Elem().Kind() == reflect.Uint8 {
					b.Write(v.Bytes())
					return
				}
				for _, e := range v.Seq2() {
					walk(e)
				}
			case reflect.String:
				b.WriteString(v.String() + "\n")
			}
		}
		walk(reflect.ValueOf(v))
		return b.String()
	}
	for range 3000 {
		v := randomValue(rng, 0, marker)
		before := dump(v)
		out := r.Redact(v)
		if text := dump(out); strings.Contains(text, marker) {
			t.Fatalf("leak in\n%s\nof\n%s", text, before)
		}
		if strings.Count(dump(v), marker) != strings.Count(before, marker) {
			t.Fatalf("input changed: %s", before)
		}
	}
}

// FuzzRedactJSON checks that redacted JSON is JSON and hides values under
// secret keys.
func FuzzRedactJSON(f *testing.F) {
	f.Add(`{"password":"x","a":[1,2.5e3,{"b":"ada@example.com"}],"ada@example.com":null}`)
	f.Add(`[] x`)
	r := newRedactor(f, Rules{})
	f.Fuzz(func(t *testing.T, text string) {
		out := r.Redact(json.RawMessage(text))
		var v any
		d := json.NewDecoder(bytes.NewReader(out))
		d.UseNumber() // the text may hold numbers beyond float64
		if len(out) == 0 && text != "" || len(out) > 0 && (!json.Valid(out) || d.Decode(&v) != nil) {
			t.Fatalf("Redact(%q) = %q", text, out)
		}
		var check func(v any)
		check = func(v any) {
			switch v := v.(type) {
			case []any:
				for _, e := range v {
					check(e)
				}
			case map[string]any:
				for k, e := range v {
					if r.HidesKey(k) && e != Redacted {
						t.Fatalf("%q: %v under %q", text, e, k)
					}
					check(e)
				}
			}
		}
		check(v)
	})
}
