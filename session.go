package veil

import (
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
)

// kindLiteral is the kind of text that already looks like a placeholder.
const kindLiteral = "literal"

// Session replaces the values in the texts of one conversation with
// placeholders and puts them back. A placeholder names the kind of the value
// and numbers it, as in [EMAIL_1], so that a language model can tell values
// apart and refer to them. The same value always gets the same placeholder.
//
// A session keeps the original values in memory for as long as it lives, and
// grows with the number of distinct values. It does not show them when it is
// printed, logged or encoded as JSON; only [Session.Restore], the streams and
// [Session.Export] give them out. Use one session per conversation: with a
// shared one, a reply to one person could name the values of another.
//
// Make a session with [NewSession] or [ImportSession]; the methods of a zero
// Session panic. It is safe for concurrent use.
type Session struct {
	// A function, because fmt calls no methods on an unexported field of
	// another struct and follows its pointers for verbs such as %s, down to
	// the values. It prints only the address of a function.
	state func() *sessionState
}

type sessionState struct {
	scanner *Scanner

	mu           sync.RWMutex
	kinds        []sessionKind
	index        map[string]int    // kind name -> index in kinds
	placeholders map[string]string // value -> placeholder
	values       map[string]string // placeholder -> value
}

// sessionKind counts the placeholders of a kind, which are numbered from 1.
type sessionKind struct {
	name  string // in upper case
	count int
}

// NewSession returns an empty session that finds values with scanner. Nil
// means the default scanner, that of [NewScanner] without detectors.
func NewSession(scanner *Scanner) *Session {
	if scanner == nil {
		scanner = defaultScanner()
	}
	st := &sessionState{
		scanner:      scanner,
		index:        map[string]int{},
		placeholders: map[string]string{},
		values:       map[string]string{},
	}
	for _, d := range scanner.detectors {
		st.kind(strings.ToUpper(d.Kind))
	}
	st.kind(strings.ToUpper(kindLiteral))
	return &Session{func() *sessionState { return st }}
}

// kind returns the index of the kind with an upper-case name, adding it.
func (st *sessionState) kind(name string) int {
	i, ok := st.index[name]
	if !ok {
		i = len(st.kinds)
		st.index[name] = i
		st.kinds = append(st.kinds, sessionKind{name: name})
	}
	return i
}

// add returns the placeholder of value, issuing one of the kind when it has
// none.
func (st *sessionState) add(kind int, value string) string {
	if p, ok := st.placeholders[value]; ok {
		return p
	}
	k := &st.kinds[kind]
	k.count++
	p := "[" + k.name + "_" + strconv.Itoa(k.count) + "]"
	value = strings.Clone(value) // do not keep the whole text
	st.placeholders[value] = p
	st.values[p] = value
	return p
}

// Protect returns text with every value the scanner finds replaced by its
// placeholder. [Session.Restore] of the result gives text back exactly.
//
// Text that already looks like one of the session's placeholders, issued or
// not, is a value too: "[EMAIL_1]" typed by a person becomes "[LITERAL_1]",
// which restores to "[EMAIL_1]" and not to an address. For the same reason,
// protect original texts, restored replies included, and not text that is
// already protected.
//
// A value is found where the scanner recognizes it. A password found after
// "password=" is not recognized later on its own.
func (s *Session) Protect(text string) string {
	st := s.state()
	hits := st.scanner.find(text)
	st.mu.Lock()
	defer st.mu.Unlock()
	literal := len(st.scanner.detectors)
	for i := strings.IndexByte(text, '['); i >= 0 && i < len(text); i++ {
		if n := st.placeholder(text[i:]); n > 0 {
			hits = append(hits, hit{i, i + n, literal, n, literal})
		}
		j := strings.IndexByte(text[i+1:], '[')
		if j < 0 {
			break
		}
		i += j
	}
	return rewrite(text, join(hits), func(h hit) string {
		kind := kindLiteral
		if h.by < literal {
			kind = st.scanner.detectors[h.by].Kind
		}
		return st.add(st.index[strings.ToUpper(kind)], text[h.start:h.end])
	})
}

// maxNumber is the most digits in the number of a placeholder. Memory runs
// out long before a session issues ten digits' worth.
const maxNumber = 10

// maxPlaceholder is the length of the longest placeholder.
const maxPlaceholder = len("[") + maxKind + len("_") + maxNumber + len("]")

// placeholder returns the length of the text at the start of s that has the
// form of a placeholder the session could have issued or could issue, or 0.
// s starts with "[".
func (st *sessionState) placeholder(s string) int {
	n := skip(s, 1, isPlaceholder)
	if n == len(s) || s[n] != ']' || n >= maxPlaceholder {
		return 0
	}
	under := strings.LastIndexByte(s[:n], '_')
	if under < 1 {
		return 0
	}
	number := s[under+1 : n]
	if number == "" || len(number) > maxNumber || number[0] == '0' || skip(number, 0, isDigit) < len(number) {
		return 0
	}
	if _, ok := st.index[s[1:under]]; !ok {
		return 0
	}
	return n + 1
}

func isPlaceholder(c byte) bool { return 'A' <= c && c <= 'Z' || isDigit(c) || c == '_' }

// started reports whether s, which starts with "[", could be the start of an
// issued placeholder.
func (st *sessionState) started(s string) bool {
	for _, k := range st.kinds {
		if k.count == 0 {
			continue
		}
		head := "[" + k.name + "_"
		if len(s) <= len(head) {
			if strings.HasPrefix(head, s) {
				return true
			}
			continue
		}
		number, ok := strings.CutPrefix(s, head)
		if !ok || len(number) > maxNumber || number[0] == '0' || skip(number, 0, isDigit) < len(number) {
			continue
		}
		// All numbers up to count are issued, so if this one is not, no
		// longer one that starts with it is.
		if n, err := strconv.Atoi(number); err == nil && n <= k.count {
			return true
		}
	}
	return false
}

// restore returns text with issued placeholders replaced by their values. The
// rest is the end of text that could be the start of a placeholder.
func (st *sessionState) restore(text string, escape bool) (restored, rest string) {
	i := strings.IndexByte(text, '[')
	if i < 0 {
		return text, ""
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	var b strings.Builder
	done := 0 // text[:done] is in b or skipped
	for i < len(text) {
		window := text[i:min(len(text), i+maxPlaceholder)]
		n := skip(window, 1, isPlaceholder)
		if n < len(window) && window[n] == ']' {
			if value, ok := st.values[window[:n+1]]; ok {
				b.WriteString(text[done:i])
				if escape {
					value = escapeJSON(value)
				}
				b.WriteString(value)
				done = i + n + 1
			}
		} else if i+n == len(text) && st.started(text[i:]) {
			rest = text[i:]
			text = text[:i]
			break
		}
		j := strings.IndexByte(text[i+n:], '[')
		if j < 0 {
			break
		}
		i += n + j
	}
	if done == 0 {
		return text, rest
	}
	b.WriteString(text[done:])
	return b.String(), rest
}

// escapeJSON returns s as it is written inside a JSON string. Bytes that are
// not UTF-8, which JSON cannot hold, become U+FFFD.
func escapeJSON(s string) string {
	b, _ := jsontext.AppendQuote(nil, s) // the error only reports such bytes
	return string(b[1 : len(b)-1])
}

// Restore returns text with every placeholder the session issued replaced by
// its value. The inserted values are not searched again.
//
// Only exact placeholders are replaced. One that a model invented, such as
// [EMAIL_9] when there are two, or altered, such as [email_1] or EMAIL_1,
// stays as it is: a guess could show the wrong person's data. Find the
// invented ones with [Session.Unknown].
//
// A restored text holds the original data. Whoever controls the reply, through
// instructions hidden in a document for example, chooses where the values go,
// so check the destination of a tool call before restoring its arguments.
func (s *Session) Restore(text string) string {
	restored, rest := s.state().restore(text, false)
	return restored + rest
}

// RestoreJSON is [Session.Restore] for text that is itself JSON, such as the
// arguments of a tool call: it escapes each value for the JSON string that
// its placeholder stands in. It does not check that the placeholder is inside
// a string, so decode the result strictly. Where JSON is nested as text in a
// JSON string, decode the outer string first.
func (s *Session) RestoreJSON(text string) string {
	restored, rest := s.state().restore(text, true)
	return restored + rest
}

// Unknown returns the placeholders in text that have a kind of the session
// but were never issued, each once, in order. Call it on a model's reply
// before restoring it, to refuse a tool call with invented values.
func (s *Session) Unknown(text string) []string {
	st := s.state()
	st.mu.RLock()
	defer st.mu.RUnlock()
	var unknown []string
	seen := map[string]bool{}
	for i := range len(text) {
		if text[i] != '[' {
			continue
		}
		p := text[i : i+st.placeholder(text[i:])]
		if _, ok := st.values[p]; p != "" && !ok && !seen[p] {
			seen[p] = true
			unknown = append(unknown, p)
		}
	}
	return unknown
}

// Len returns the number of values the session holds.
func (s *Session) Len() int {
	s.state().mu.RLock()
	defer s.state().mu.RUnlock()
	return len(s.state().values)
}

// Stream returns a restorer for one reply that arrives in chunks.
func (s *Session) Stream() *Restorer { return &Restorer{session: s} }

// StreamJSON is [Session.Stream] for a reply that is itself JSON, such as the
// arguments of a tool call. It escapes values as [Session.RestoreJSON] does.
// Use one restorer for each tool call.
func (s *Session) StreamJSON() *Restorer { return &Restorer{session: s, escape: true} }

// Restorer restores a text that arrives in chunks, cut anywhere, even inside
// a placeholder or a character. What it returns, put together, is what
// [Session.Restore] returns for the whole text, provided the session issues no
// placeholders in between.
//
// It holds back only an end of the text that could still become a placeholder
// the session has issued, which is never as long as the longest of those.
// A Restorer is not safe for concurrent use.
type Restorer struct {
	session *Session
	escape  bool
	held    string
}

// Push adds a chunk and returns the text that is ready, which may be empty.
func (r *Restorer) Push(chunk string) string {
	restored, rest := r.session.state().restore(r.held+chunk, r.escape)
	r.held = strings.Clone(rest)
	return restored
}

// Flush returns the text still held back. Call it at the end of the reply.
// The restorer can then be used for another one.
func (r *Restorer) Flush() string {
	held := r.held
	r.held = ""
	return held
}

// exported is the form of an exported session. The values are bytes because
// JSON strings cannot hold text that is not UTF-8.
type exported struct {
	Version int            `json:"version"`
	Kinds   []exportedKind `json:"kinds"`
}

// exportedKind holds the values of a kind in the order of their numbers.
type exportedKind struct {
	Kind   string   `json:"kind"`
	Values [][]byte `json:"values"`
}

// Export returns the session's placeholders and values, for [ImportSession]
// to continue the conversation in another process.
//
// Warning: the result holds every original value in readable form. Base64 is
// not encryption. Encrypt it before it leaves the process, never log it, and
// delete it with the conversation.
func (s *Session) Export() []byte {
	st := s.state()
	st.mu.RLock()
	defer st.mu.RUnlock()
	out := exported{Version: 1, Kinds: make([]exportedKind, len(st.kinds))}
	for i, k := range st.kinds {
		values := make([][]byte, k.count)
		for n := range values {
			values[n] = []byte(st.values["["+k.name+"_"+strconv.Itoa(n+1)+"]"])
		}
		out.Kinds[i] = exportedKind{strings.ToLower(k.name), values}
	}
	b, err := json.Marshal(out)
	if err != nil {
		panic(err) // strings and bytes always encode
	}
	return b
}

// ImportSession returns a session that continues an exported one. Give it a
// scanner with the same detectors, or nil if the first session had nil. It
// fails with [ErrInvalid] when data was not made by [Session.Export]; the
// error does not quote data.
//
// The two sessions are separate from then on. If both go on to protect new
// text, the same placeholder comes to stand for different values, so let one
// process at a time own a conversation. Data from an untrusted source decides
// what placeholders turn into: authenticate it.
func ImportSession(scanner *Scanner, data []byte) (*Session, error) {
	var in exported
	if json.Unmarshal(data, &in) != nil {
		return nil, invalidf("session data")
	}
	if in.Version != 1 {
		return nil, invalidf("session data of version %d", in.Version)
	}
	s := NewSession(scanner)
	for _, k := range in.Kinds {
		if !validKind(k.Kind) {
			return nil, invalidf("session data: kind")
		}
		i := s.state().kind(strings.ToUpper(k.Kind))
		if s.state().kinds[i].count > 0 {
			return nil, invalidf("session data: kind listed twice")
		}
		for _, v := range k.Values {
			if _, ok := s.state().placeholders[string(v)]; ok || len(v) == 0 {
				return nil, invalidf("session data: empty or repeated value")
			}
			s.state().add(i, string(v))
		}
	}
	return s, nil
}

// String describes the session without its values.
func (s Session) String() string {
	n := 0
	if s.state != nil {
		n = s.Len()
	}
	return fmt.Sprintf("veil.Session(%d values)", n)
}

// Format writes what [Session.String] returns, whatever the verb.
func (s Session) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, s.String()) }

// LogValue logs what [Session.String] returns.
func (s Session) LogValue() slog.Value { return slog.StringValue(s.String()) }

// MarshalJSON encodes what [Session.String] returns, so that a session inside
// a logged or published struct gives nothing away. Use [Session.Export] to
// save a session.
func (s Session) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }
