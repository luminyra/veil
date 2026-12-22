package veil

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"io"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
	"uuid"
)

// Redacted replaces a value that is hidden for its name or its shape.
const Redacted = "[REDACTED]"

const (
	// maxDepth is how deep a Redactor looks into nested values.
	maxDepth = 100
	// maxNodes is how many values a Redactor copies in one call. It ends the
	// walk of a value that shares pointers and unfolds without end.
	maxNodes = 1 << 20
)

// DefaultKeys returns the key suffixes whose values a [Redactor] hides unless
// Rules.NoDefaultKeys is set. A key matches when it ends with one of them
// after both are put in lower case and stripped of "-", "_", "." and spaces:
// "X-Api-Key" and "refreshToken" match "apikey" and "token", "token_count"
// does not.
func DefaultKeys() []string {
	return []string{
		"password", "passwords", "passwd", "pwd", "passphrase", "passcode", "secret", "secrets",
		"token", "apikey", "apikeys", "accesskey", "privatekey", "secretkey", "signingkey", "encryptionkey",
		"credential", "credentials", "authorization", "cookie", "setcookie", "signature",
		"otp", "totp", "recoverycode", "recoverycodes", "cvv", "cvc", "cardnumber",
	}
}

// Rules says what a [Redactor] hides. The zero Rules hide the values of
// [DefaultKeys] and everything that the default scanner finds.
type Rules struct {
	// Keys are more key suffixes whose values are hidden at any depth,
	// matched as those of DefaultKeys are.
	Keys []string
	// Allow lists key suffixes that DefaultKeys or Keys would match but that
	// name no secret, such as "next_page_token". Their values still go
	// through the scanner.
	Allow []string
	// Paths are dotted paths whose values are hidden, such as
	// "request.headers.x-tenant". A "*" segment matches any key. Slices are
	// transparent: "items.price" matches the price of every item. Segments
	// match keys exactly, case included; a struct field has the name of its
	// json tag, or its Go name. Allow does not affect paths.
	Paths []string
	// Scanner masks what it finds in strings, whole numbers and map keys. Nil
	// means the default scanner.
	Scanner *Scanner
	// NoDefaultKeys drops DefaultKeys.
	NoDefaultKeys bool
}

// Redactor makes redacted copies of structured values. It is immutable and
// safe for concurrent use. Make one with [NewRedactor].
type Redactor struct {
	keys    []string
	allow   []string
	paths   [][]string
	scanner *Scanner
}

// NewRedactor returns a redactor with rules. It fails with [ErrInvalid] for a
// key or path segment that is empty.
func NewRedactor(rules Rules) (*Redactor, error) {
	r := &Redactor{scanner: rules.Scanner}
	if r.scanner == nil {
		r.scanner = defaultScanner()
	}
	keys := rules.Keys
	if !rules.NoDefaultKeys {
		keys = append(DefaultKeys(), keys...)
	}
	for _, k := range keys {
		if k = normalizeKey(k); k == "" {
			return nil, invalidf("empty key")
		}
		r.keys = append(r.keys, k)
	}
	for _, k := range rules.Allow {
		if k = normalizeKey(k); k == "" {
			return nil, invalidf("empty allowed key")
		}
		r.allow = append(r.allow, k)
	}
	for _, p := range rules.Paths {
		segments := strings.Split(p, ".")
		if slices.Contains(segments, "") {
			return nil, invalidf("path %q has an empty segment", p)
		}
		r.paths = append(r.paths, segments)
	}
	return r, nil
}

func normalizeKey(k string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '-', '_', '.', ' ':
			return -1
		}
		return r
	}, strings.ToLower(k))
}

// HidesKey reports whether r hides the value of key wherever it appears. Use
// it where key and value are not in one structure, as in a log handler.
func (r *Redactor) HidesKey(key string) bool {
	k := normalizeKey(key)
	match := func(suffix string) bool { return strings.HasSuffix(k, suffix) }
	return slices.ContainsFunc(r.keys, match) && !slices.ContainsFunc(r.allow, match)
}

// Redact returns a redacted deep copy of v, of the same type. It never
// changes v, and the copy shares no memory with it that could be written to.
//
// Values are hidden by the name of their map key or struct field, by path, and
// by what the scanner finds in strings, in whole numbers and in map keys. A hidden
// value becomes [Redacted] where the type allows it, that is in a string, a
// []byte or an interface such as the values of a map[string]any, and the zero
// value of its type elsewhere. [json.RawMessage] and [jsontext.Value] are
// decoded, redacted and encoded again, with object members sorted by name; a
// message that is not JSON is hidden.
//
// The field tag veil controls single struct fields:
//
//	veil:"redact"       hide the value
//	veil:"allow"        ignore the field's name; the scanner still applies
//	veil:"email"        mask a string with MaskEmail; also phone, resident_id, card and token
//
// Any other value of the tag hides the field, so that a typing error does not
// leak, and so does the tag secret:"true".
//
// What Redact does not understand it leaves out rather than passes on:
// unexported fields, channels, functions, and []byte or byte arrays that are
// not UTF-8 text are missing or zero in the copy, and [Redacted] in an
// interface. Exceptions are [time.Time] and [uuid.UUID], which are copied. An
// error in an interface becomes its redacted message. Map entries whose keys
// are not strings, numbers or booleans are dropped, and so are those with a
// number for a key that the scanner finds. Values nested more than 100 deep
// or after about the first million are hidden.
func (r *Redactor) Redact[T any](v T) T {
	var out T
	w := walker{r: r}
	reflect.ValueOf(&out).Elem().Set(w.value(reflect.ValueOf(&v).Elem()))
	return out
}

// walker holds the state of one call of Redact.
type walker struct {
	r     *Redactor
	path  []string
	depth int
	nodes int
}

// enter counts a value and reports whether it is within the limits. Each true
// result needs a call of leave.
func (w *walker) enter() bool {
	if w.depth == maxDepth || w.nodes == maxNodes {
		return false
	}
	w.depth++
	w.nodes++
	return true
}

func (w *walker) leave() { w.depth-- }

// any returns the redacted copy of a value held by an interface, which may be
// of another type.
func (w *walker) any(v any) any {
	if v == nil {
		return nil
	}
	if !w.enter() {
		return Redacted
	}
	defer w.leave()
	switch v := v.(type) {
	case string:
		return w.r.scanner.Mask(v)
	case bool, time.Time, time.Duration, uuid.UUID:
		return v
	case map[string]any:
		return w.stringMap(v)
	case []any:
		if v == nil {
			return v
		}
		out := make([]any, len(v))
		for i, e := range v {
			out[i] = w.any(e)
		}
		return out
	case json.Number:
		if masked, found := w.number(string(v)); found {
			return masked
		}
		return v
	case error:
		return w.r.scanner.Mask(errorText(v))
	}
	src := reflect.ValueOf(v)
	if text, ok := numberText(src); ok {
		if masked, found := w.number(text); found {
			return masked
		}
		return v
	}
	t := src.Type()
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if opaque(t) || binary(src) {
		return Redacted
	}
	return w.copied(src).Interface()
}

// stringMap is the copy of the most common shape, made without reflection.
func (w *walker) stringMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	names := w.maskKeys(func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	})
	for k, v := range m {
		name, ok := names[k]
		if !ok {
			name = k
		}
		w.path = append(w.path, k)
		if w.r.HidesKey(k) || w.pathHidden() {
			out[name] = Redacted
		} else {
			out[name] = w.any(v)
		}
		w.path = w.path[:len(w.path)-1]
	}
	return out
}

// maskKeys returns new names for the keys that hold a value the scanner finds.
// Keys that would get the same name are numbered in the order of the
// originals, as in "a***@example.com#2".
func (w *walker) maskKeys(keys func(yield func(string) bool)) map[string]string {
	var found []string
	taken := map[string]bool{}
	for k := range keys {
		if len(w.r.scanner.find(k)) > 0 {
			found = append(found, k)
		} else {
			taken[k] = true
		}
	}
	if found == nil {
		return nil
	}
	slices.Sort(found)
	names := make(map[string]string, len(found))
	count := map[string]int{}
	for _, k := range found {
		masked := w.r.scanner.Mask(k)
		name := masked
		for {
			count[masked]++
			if n := count[masked]; n > 1 {
				name = masked + "#" + strconv.Itoa(n)
			}
			if !taken[name] {
				break
			}
		}
		taken[name] = true
		names[k] = name
	}
	return names
}

func (w *walker) pathHidden() bool {
	return slices.ContainsFunc(w.r.paths, func(rule []string) bool {
		return slices.EqualFunc(rule, w.path, func(segment, key string) bool {
			return segment == "*" || segment == key
		})
	})
}

// value returns the redacted copy of src with the same type, which is the zero
// value where there is no other way to hide something.
func (w *walker) value(src reflect.Value) reflect.Value {
	t := src.Type()
	zero := reflect.Zero(t)
	if t.Kind() == reflect.Interface {
		return w.iface(src)
	}
	if !w.enter() {
		return zero
	}
	defer w.leave()
	return w.copied(src)
}

// copied is value without the check of the limits.
func (w *walker) copied(src reflect.Value) reflect.Value {
	t := src.Type()
	zero := reflect.Zero(t)
	switch t {
	case reflect.TypeFor[time.Time](), reflect.TypeFor[uuid.UUID]():
		return src
	case reflect.TypeFor[json.RawMessage](), reflect.TypeFor[jsontext.Value]():
		if src.IsNil() {
			return zero
		}
		return reflect.ValueOf(w.rawJSON(src.Bytes())).Convert(t)
	case reflect.TypeFor[json.Number]():
		if _, found := w.number(src.String()); found {
			return zero
		}
		return src
	case reflect.TypeFor[map[string]any]():
		return reflect.ValueOf(w.stringMap(src.Interface().(map[string]any)))
	}
	if text, ok := numberText(src); ok {
		if _, found := w.number(text); found {
			return zero
		}
		return src
	}
	switch t.Kind() {
	case reflect.Bool:
		return src
	case reflect.String:
		return reflect.ValueOf(w.r.scanner.Mask(src.String())).Convert(t)
	case reflect.Slice:
		return w.slice(src)
	case reflect.Array:
		if binary(src) {
			return zero
		}
		out := reflect.New(t).Elem()
		if t.Elem().Kind() == reflect.Uint8 {
			reflect.Copy(out, src)
			if len(w.r.scanner.find(byteString(out))) > 0 {
				return zero
			}
			return out
		}
		for i := range src.Len() {
			out.Index(i).Set(w.value(src.Index(i)))
		}
		return out
	case reflect.Map:
		return w.mapping(src)
	case reflect.Pointer:
		if src.IsNil() {
			return zero
		}
		out := reflect.New(t.Elem())
		out.Elem().Set(w.value(src.Elem()))
		return out.Convert(t)
	case reflect.Struct:
		out := reflect.New(t).Elem()
		w.fields(out, src)
		return out
	}
	return zero // channels, functions and unsafe pointers
}

func (w *walker) slice(src reflect.Value) reflect.Value {
	t := src.Type()
	if src.IsNil() || binary(src) {
		return reflect.Zero(t)
	}
	if t.Elem().Kind() == reflect.Uint8 {
		return byteSlice(t, w.r.scanner.Mask(byteString(src)))
	}
	out := reflect.MakeSlice(t, src.Len(), src.Len())
	for i := range src.Len() {
		out.Index(i).Set(w.value(src.Index(i)))
	}
	return out
}

func (w *walker) iface(src reflect.Value) reflect.Value {
	t := src.Type()
	zero := reflect.Zero(t)
	if src.IsNil() {
		return zero
	}
	out := w.any(src.Elem().Interface())
	if text, ok := out.(string); ok && src.Type().Implements(reflect.TypeFor[error]()) {
		out = redactedError(text)
	}
	if out == nil || !reflect.TypeOf(out).AssignableTo(t) {
		return zero
	}
	// A new value of the interface type, for the caller to set anywhere.
	slot := reflect.New(t).Elem()
	slot.Set(reflect.ValueOf(out))
	return slot
}

func (w *walker) mapping(src reflect.Value) reflect.Value {
	t := src.Type()
	if src.IsNil() {
		return reflect.Zero(t)
	}
	names := w.maskKeys(func(yield func(string) bool) {
		for k := range src.Seq() {
			if text, isString, ok := keyText(k); ok && isString && !yield(text) {
				return
			}
		}
	})
	out := reflect.MakeMapWithSize(t, src.Len())
	for k, v := range src.Seq2() {
		text, isString, ok := keyText(k)
		if !ok {
			continue
		}
		if isString {
			if name, found := names[text]; found {
				inner := k
				if k.Kind() == reflect.Interface {
					inner = k.Elem()
				}
				k = reflect.ValueOf(name).Convert(inner.Type())
			}
		} else if _, found := w.number(text); found {
			continue
		}
		w.path = append(w.path, text)
		if w.r.HidesKey(text) || w.pathHidden() {
			v = hidden(v)
		} else {
			v = w.value(v)
		}
		w.path = w.path[:len(w.path)-1]
		out.SetMapIndex(k, v)
	}
	return out
}

// keyText returns the text of a map key and whether it is a string. It is not
// ok for keys that are neither strings, numbers nor booleans.
func keyText(k reflect.Value) (text string, isString, ok bool) {
	if k.Kind() == reflect.Interface {
		k = k.Elem()
	}
	switch k.Kind() {
	case reflect.String:
		return k.String(), true, true
	case reflect.Bool:
		return strconv.FormatBool(k.Bool()), false, true
	}
	text, ok = numberText(k)
	return text, false, ok
}

// fields sets the fields of the struct out to redacted copies of those of src.
func (w *walker) fields(out, src reflect.Value) {
	for f := range src.Type().Fields() {
		field, target := src.FieldByIndex(f.Index), out.FieldByIndex(f.Index)
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		tag := f.Tag.Get("veil")
		if tag == "" && f.Tag.Get("secret") == "true" {
			tag = "redact"
		}
		if f.Anonymous && name == "" && tag == "" && embeds(f.Type) {
			// The fields of an embedded struct belong to the outer one, and
			// can be set even when the type of the embedded one is unexported.
			if f.Type.Kind() == reflect.Pointer {
				if field.IsNil() || !f.IsExported() {
					continue
				}
				target.Set(reflect.New(f.Type.Elem()))
				field, target = field.Elem(), target.Elem()
			}
			if w.enter() {
				w.fields(target, field)
				w.leave()
			}
			continue
		}
		if !f.IsExported() {
			continue
		}
		if name == "" || name == "-" {
			name = f.Name
		}
		w.path = append(w.path, name)
		byName := w.r.HidesKey(name) || w.r.HidesKey(f.Name)
		mask, masks := tagMask(tag)
		switch {
		case w.pathHidden():
			target.Set(hidden(field))
		case masks:
			target.Set(w.maskWith(field, mask))
		case tag == "allow", tag == "" && !byName:
			target.Set(w.value(field))
		default:
			target.Set(hidden(field))
		}
		w.path = w.path[:len(w.path)-1]
	}
}

// embeds reports whether the fields of an embedded t count as those of the
// struct around it.
func embeds(t reflect.Type) bool {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.Kind() == reflect.Struct && t != reflect.TypeFor[time.Time]()
}

// tagMask returns the function that a value of the veil tag names.
func tagMask(tag string) (func(string) string, bool) {
	switch tag {
	case KindEmail:
		return MaskEmail, true
	case KindPhone:
		return MaskPhone, true
	case KindResidentID:
		return MaskResidentID, true
	case KindCard:
		return MaskCard, true
	case "token":
		return MaskToken, true
	}
	return nil, false
}

// maskWith returns v with mask applied to it when it is a string, or a pointer
// to or slice of strings. Anything else is hidden.
func (w *walker) maskWith(v reflect.Value, mask func(string) string) reflect.Value {
	t := v.Type()
	if !w.enter() {
		return reflect.Zero(t)
	}
	defer w.leave()
	switch {
	case t.Kind() == reflect.String && t != reflect.TypeFor[json.Number]():
		return reflect.ValueOf(mask(v.String())).Convert(t)
	case t.Kind() == reflect.Pointer && !v.IsNil():
		out := reflect.New(t.Elem())
		out.Elem().Set(w.maskWith(v.Elem(), mask))
		return out.Convert(t)
	case t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.String && !v.IsNil():
		out := reflect.MakeSlice(t, v.Len(), v.Len())
		for i := range v.Len() {
			out.Index(i).Set(w.maskWith(v.Index(i), mask))
		}
		return out
	}
	return hidden(v)
}

// hidden returns what replaces v: Redacted if its type can hold that, and the
// zero value otherwise.
func hidden(v reflect.Value) reflect.Value {
	t := v.Type()
	switch {
	case t == reflect.TypeFor[json.RawMessage](), t == reflect.TypeFor[jsontext.Value]():
		return byteSlice(t, strconv.Quote(Redacted))
	case t == reflect.TypeFor[json.Number]():
		return reflect.Zero(t)
	case t.Kind() == reflect.String:
		return reflect.ValueOf(Redacted).Convert(t)
	case t.Kind() == reflect.Interface && t.NumMethod() == 0:
		return reflect.ValueOf(Redacted)
	case t.Kind() == reflect.Slice && t.Elem().Kind() == reflect.Uint8 && !v.IsNil():
		return byteSlice(t, Redacted)
	case t.Kind() == reflect.Pointer && t.Elem().Kind() == reflect.String && !v.IsNil():
		out := reflect.New(t.Elem())
		out.Elem().Set(hidden(v.Elem()))
		return out.Convert(t)
	}
	return reflect.Zero(t)
}

// opaque reports whether t is a type of which a copy would hold nothing: a
// channel, a function, or a struct with only unexported fields.
func opaque(t reflect.Type) bool {
	switch t.Kind() {
	case reflect.Chan, reflect.Func, reflect.UnsafePointer:
		return true
	}
	if t.Kind() != reflect.Struct || t.NumField() == 0 || t == reflect.TypeFor[time.Time]() {
		return false
	}
	for f := range t.Fields() {
		if f.IsExported() || f.Anonymous {
			return false
		}
	}
	return true
}

// binary reports whether v holds bytes that are not UTF-8 text.
func binary(v reflect.Value) bool {
	switch v.Kind() {
	case reflect.Slice, reflect.Array:
		return v.Type().Elem().Kind() == reflect.Uint8 && v.Type() != reflect.TypeFor[uuid.UUID]() && !utf8.ValidString(byteString(v))
	}
	return false
}

// byteString returns the bytes of a slice or array.
func byteString(v reflect.Value) string {
	if v.Kind() == reflect.Slice {
		return string(v.Bytes())
	}
	b := make([]byte, v.Len())
	for i := range b {
		b[i] = byte(v.Index(i).Uint())
	}
	return string(b)
}

// byteSlice returns the bytes of s as a slice of type t.
func byteSlice(t reflect.Type, s string) reflect.Value {
	out := reflect.MakeSlice(t, len(s), len(s))
	reflect.Copy(out, reflect.ValueOf(s))
	return out
}

// number masks the text of a whole number in which the scanner finds
// something. Fractions are never phone or card numbers.
func (w *walker) number(text string) (masked string, found bool) {
	if f, err := strconv.ParseFloat(text, 64); err == nil && strings.ContainsAny(text, ".eE") {
		if text = formatFloat(f); strings.Contains(text, ".") {
			return text, false
		}
	}
	masked = w.r.scanner.Mask(text)
	return masked, masked != text
}

// numberText returns the decimal text of a number.
func numberText(v reflect.Value) (string, bool) {
	switch v.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(v.Int(), 10), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return strconv.FormatUint(v.Uint(), 10), true
	case reflect.Float32, reflect.Float64:
		return formatFloat(v.Float()), true
	case reflect.Complex64, reflect.Complex128:
		return strconv.FormatComplex(v.Complex(), 'f', -1, 128), true
	}
	return "", false
}

// formatFloat writes numbers as large as a card number without an exponent.
func formatFloat(f float64) string {
	if -1e20 < f && f < 1e20 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// rawJSON redacts a JSON text. Text that is not JSON is hidden.
func (w *walker) rawJSON(data []byte) []byte {
	fail := []byte(strconv.Quote(Redacted))
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return fail
	}
	if _, err := d.Token(); err != io.EOF {
		return fail
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if e.Encode(w.any(v)) != nil {
		return fail
	}
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}

// redactedError stands in for an error where an interface with methods has to
// hold one.
type redactedError string

func (e redactedError) Error() string { return string(e) }

// errorText returns err.Error(), or Redacted when that panics, as on some
// typed nil pointers.
func errorText(err error) (text string) {
	defer func() {
		if recover() != nil {
			text = Redacted
		}
	}()
	return err.Error()
}
