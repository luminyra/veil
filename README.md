<img align="right" src="https://images.luminyra.dev/luminyra/github/veil/logo-v6.webp" alt="A veiled envelope with a red wax seal." width="96" height="96">

# veil

[![Go Reference](https://pkg.go.dev/badge/github.com/luminyra/veil.svg)](https://pkg.go.dev/github.com/luminyra/veil)
[![CI](https://github.com/luminyra/veil/actions/workflows/ci.yml/badge.svg)](https://github.com/luminyra/veil/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/luminyra/veil)](https://goreportcard.com/report/github.com/luminyra/veil)
[![Go 1.27+](https://img.shields.io/badge/Go-1.27%2B-00ADD8?logo=go&logoColor=white)](https://go.dev/doc/devel/release)

veil hides personal data and secrets in Go programs. A veil covers a face and can be lifted: veil masks values for display and logs, and it can also swap them for placeholders before text goes to a language model and put them back in the reply.

- **Masks that never slip.** `MaskEmail`, `MaskPhone` and their siblings shorten a known value. A value too short to mask is hidden completely instead of being returned as it was.
- **Detection in free text.** Eleven detectors find email addresses, phone numbers, PRC resident IDs, bank cards, IP addresses, JWTs, HTTP credentials, API keys, private keys, passwords in URLs and `key=value` secrets, with byte offsets. Add your own with a regular expression or a function.
- **Redacted copies of structured data.** One call copies a map, a struct, raw JSON or any mix of them, hiding values by key, path, struct tag and content. The input is never changed, and what veil does not understand is left out of the copy.
- **Reversible placeholders.** A session turns `ada@example.com` into `[EMAIL_1]` throughout a conversation and restores it exactly, also from a stream that cuts a placeholder anywhere and inside the JSON of a tool call.

<p align="center"><img src="https://images.luminyra.dev/luminyra/github/veil/cover.webp" alt="A flowing teal veil lifts to reveal a sealed letter." width="640"></p>

## Contents

- [When to use it](#when-to-use-it) · [Install](#install) · [Getting started](#getting-started)
- [Common tasks](#common-tasks) · [Limits](#limits) · [How it works](#how-it-works) · [API at a glance](#api-at-a-glance) · [Development](#development)

## When to use it

Use veil to keep secrets and personal data out of logs, audit trails, error reports and prompts, and to show people a recognizable part of a value they already know.

Do not use it as proof that text is anonymous. veil works with patterns and checksums: it does not find names, street addresses or anything else that takes understanding, and it misses values written in ways it does not know. [Limits](#limits) lists what to expect. It is not an HTTP proxy and knows no provider's request format; you call it on the texts you send and receive.

[Microsoft Presidio](https://microsoft.github.io/presidio/) detects far more kinds of data, names included, with language models, and runs as a Python library or service. [gitleaks](https://github.com/gitleaks/gitleaks) knows many more credential formats and is the better tool for scanning repositories. veil is a small library to call inline in a Go service, without a model or a network hop. For log attributes whose keys you know, `slog.HandlerOptions.ReplaceAttr` alone may be enough.

## Install

```sh
go get github.com/luminyra/veil@main
```

There is no tagged version yet, so this installs the current state of the main branch. Requires Go 1.27 or later. veil imports only the standard library.

## Getting started

```go
package main

import (
	"fmt"

	"github.com/luminyra/veil"
)

func main() {
	session := veil.NewSession(nil)
	prompt := session.Protect("Tell ada@example.com that +1 415 555 0123 called. The door code is password=tulip-42.")
	fmt.Println(prompt)

	// The model sees only placeholders, and its reply arrives in chunks.
	stream := session.Stream()
	for _, chunk := range []string{"Dear [EM", "AIL_1], please call [PHONE", "_1", "] back."} {
		fmt.Print(stream.Push(chunk))
	}
	fmt.Println(stream.Flush())
}
```

```text
Tell [EMAIL_1] that [PHONE_1] called. The door code is password=[SECRET_1]
Dear ada@example.com, please call +1 415 555 0123 back.
```

The full stop after `tulip-42` went into the placeholder: an unquoted secret extends to the next space, because a password may end with any character.

<a href="https://images.luminyra.dev/luminyra/github/veil/demo.webp"><img src="https://images.luminyra.dev/luminyra/github/veil/demo.webp" alt="The model sees [EMAIL_1] and [PHONE_1]. The session restores ada@example.com and +1 415 555 0123 in the streamed reply." width="960"></a>

## Common tasks

### Mask a value you know

| Call | Result |
| --- | --- |
| `veil.MaskEmail("ada@example.com")` | `a***@example.com` |
| `veil.MaskPhone("+8613800138000")` | `+86*******8000` |
| `veil.MaskPhone("+1 (415) 555-0123")` | `+1 (4**) ***-0123` |
| `veil.MaskResidentID("11010519491231002X")` | `1****************X` |
| `veil.MaskCard("4111 1111 1111 1111")` | `**** **** **** 1111` |
| `veil.MaskToken("sk-abcdefghijklmnop")` | `****mnop` |
| `veil.Mask("13800138000", 3, 4)` | `138****8000` |

`Mask` keeps the given numbers of first and last characters. If that would hide less than a third of the value, it hides everything: `veil.Mask("4711", 2, 2)` is `****`. The other functions hide everything when the value is not of their kind, so text that ends up in the phone field does not show its last characters. Only `MaskEmail` and `MaskToken` hide the length of the value.

### Find and mask values in text

```go
scanner, err := veil.NewScanner() // all built-in detectors
if err != nil {
	return err
}
line := "ada@example.com from 203.0.113.7: GET /?access_token=t0psecret failed: postgres://app:hunter2@db/app refused"
for _, m := range scanner.Find(line) {
	fmt.Println(m.Kind, m.Start, m.End)
}
fmt.Println(scanner.Mask(line))
```

```text
email 0 15
ip 21 32
secret 53 62
password 86 93
a***@example.com from [REDACTED:ip]: GET /?access_token=[REDACTED:secret] failed: postgres://app:[REDACTED:password]@db/app refused
```

Build a scanner once and share it; it is safe for concurrent use. A `Match` holds offsets and not the value, so it can be logged. `Scanner.Replace` calls a function for each match instead.

Pass detectors to choose what is found: `veil.NewScanner(veil.Secrets()...)` leaves personal data alone, and `veil.NewScanner(append(veil.Secrets(), veil.Emails())...)` adds one kind back.

### Add a detector

```go
order := veil.Regexp("order", regexp.MustCompile(`\border (\d{1,12})\b`))
order.Mask = func(value string) string { return veil.Mask(value, 0, 2) }
scanner, err := veil.NewScanner(append(veil.Secrets(), order)...)
// scanner.Mask("order 20261223 token=abc") == "order ******23 token=[REDACTED:secret]"
```

If the expression has a capturing group, only the group is the value. For anything a regular expression cannot check, set `Detector.Find` to a function that reports byte offsets. Known values, such as the customer's name from your database, can be found that way too.

### Redact structured data

```go
redactor, err := veil.NewRedactor(veil.Rules{
	Keys:  []string{"ssn"},             // key suffixes, besides veil.DefaultKeys()
	Paths: []string{"items.price"},     // exact paths; slices are transparent, "*" is any key
	Allow: []string{"next_page_token"}, // ends with "token" but is no secret
})
if err != nil {
	return err
}
clean := redactor.Redact(event) // a map[string]any, struct, json.RawMessage, ...
```

`Redact` returns a deep copy of the same type. Keys match by their end, without regard to case, `-`, `_`, `.` and spaces: `X-Api-Key` and `refreshToken` are hidden, `token_count` is not. Every string, whole number and map key also goes through the scanner, so `{"note": "mail ada@example.com"}` and `{"contact": 13800138000}` are covered without a rule.

For structs, field names count as keys, and the `veil` tag decides single fields:

```go
type User struct {
	Name     string
	Email    string `veil:"email"` // or phone, resident_id, card, token: mask
	Password string                // hidden for its name
	Notes    string `veil:"redact"` // hide
	Cursor   string `veil:"allow" json:"page_token"` // keep despite its name
}
```

A misspelled tag value hides the field. The tag `secret:"true"` works like `veil:"redact"`.

What cannot be checked does not pass: unexported fields, channels, functions and bytes that are not text are missing from the copy, or read `[REDACTED]` where the type is an interface. This includes types that keep their state in unexported fields, such as `big.Int` and `netip.Addr`; `time.Time` and `uuid.UUID` are copied. The copy is meant for output, not for further computation.

### Redact log attributes

```go
logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
	ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
		switch {
		case len(groups) == 0 && (a.Key == slog.TimeKey || a.Key == slog.LevelKey):
			return a
		case redactor.HidesKey(a.Key):
			return slog.String(a.Key, veil.Redacted)
		}
		return slog.Any(a.Key, redactor.Redact(a.Value.Any()))
	},
}))
```

This scans every string that is logged. Where that costs too much, use `HidesKey` alone and scan only messages from outside.

### Talk to a language model

Keep one `Session` per conversation. Protect each text that goes out, and restore each text that comes back. The same value has the same placeholder throughout, so the model can tell people apart and refer to them.

```go
session := veil.NewSession(scanner)      // nil means all built-in detectors
out := session.Protect(userMessage)      // send this
in := session.Restore(reply)             // show this
args := session.RestoreJSON(call.Arguments) // JSON text: values are escaped
```

Tell the model what it is looking at, for example: *Text such as [EMAIL_1] stands for a value you cannot see. Copy it exactly when you need the value.*

What happens at the edges:

| Case | Behavior |
| --- | --- |
| The user's own text contains `[EMAIL_1]` | It is protected as a value, `[LITERAL_1]`, and comes back as typed. This applies to every text in the form of one of the session's placeholders; `[STEP_1]` is left alone. |
| The model invents `[EMAIL_9]` | It stays as it is. `Session.Unknown` lists such placeholders, so you can refuse a tool call that has them. |
| The model alters one, as in `[email_1]`, `EMAIL_1` or, in a URL, `%5BEMAIL_1%5D` | It stays as it is. veil does not guess, because a wrong guess shows somebody else's data. |
| A placeholder in JSON text | `RestoreJSON` and `StreamJSON` escape the value for a JSON string. Bytes that are not UTF-8 become U+FFFD there. |
| Text is protected twice | It must be restored twice. Protect original texts, with earlier replies restored, on every turn. |
| A stream ends inside a placeholder | `Flush` returns the held text unchanged. |

Use one `Stream` per reply and one `StreamJSON` per tool call, because their chunks interleave.

**Restoring gives data to whoever wrote the reply.** A document with hidden instructions can make a model put `[SECRET_1]` into the URL of a web request. Restore text for the user's eyes freely, but check the tool and the destination before you restore the arguments of a call.

### Continue on another replica

```go
data := session.Export()                       // encrypt before it leaves the process
session, err := veil.ImportSession(scanner, data) // the same detectors
```

**The exported data holds every original value in readable form.** Base64 is not encryption. Encrypt and authenticate it, never log it, and delete it with the conversation. Let one process at a time own a conversation: two that go on separately give the same placeholder to different values.

A session is otherwise careful with what it holds. Printed with any fmt verb, logged with slog or encoded as JSON, also inside another struct, it shows only `veil.Session(3 values)` or an address. It does not protect against a memory dump.

## Limits

Both kinds of error happen. Test with your own data, and choose detectors to suit it.

| Kind | Found although harmless | Missed |
| --- | --- | --- |
| `email` | file names such as `icon@2x.png` | addresses in other scripts, quoted local parts; the `o'` in `o'hara@example.com` |
| `phone` | any 11 digits from 13000000000 to 19999999999, signed numbers of 8 or more digits | national formats outside mainland China, such as `(415) 555-0123`; international numbers without `+` |
| `resident_id` | few: region, date and check character must fit | 15-digit numbers, numbers with spaces |
| `card` | one in ten numbers with a card's prefix and length, such as some order numbers | numbers with other separators, or mistyped ones |
| `ip` | version numbers such as `1.2.3.4` | IPv6 addresses shorter than six characters, except `::1` |
| `jwt` | dotted base64url text that starts with `eyJ` | tokens cut off before the second dot |
| `credential` | `bearer certificate`, any word of eight letters after "bearer" | other schemes, unless after `Authorization:` |
| `api_key` | long names such as `sk-learn-contrib-examples` | keys without a known prefix |
| `private_key` | | a key body without its `BEGIN` line |
| `password` | a port and path fragment such as `http://h:80?to=a@b` | passwords with an unescaped `/` |
| `secret` | `password: required`, `unexpected token: end` | names that do not say so, XML elements, percent-encoded `=`, the words after the first space of an unquoted value, cookies |

More to know:

- A phone number is checked against E.164 and then some. The format allows a `+` and 2 to 15 digits; in free text the detector wants at least 8, exactly 11 for `+1` and `+7`, and 11 to 13 for `+86`. A number that a validator accepts may thus not be detected. `MaskPhone` has no such condition.
- Digits and letters must be ASCII. Full-width digits, zero-width characters inside a value and other disguises are not seen through.
- Text with escapes, such as raw JSON or URL-encoded text, is scanned as it stands: in `"\nada@example.com"` the `n` of the escape looks like part of the address. Decode first, or give `Redact` a `json.RawMessage`.
- A secret that is found by its context, as in `password=tulip`, is not found where it stands alone.
- Placeholders tell the kind of a value, and which values are equal.
- Scanning takes time in proportion to the text, whatever it contains, and veil sets no limit on its size. A custom regular expression can be slower; see `Regexp`. `Redact` stops looking 100 levels deep or after about a million values and hides the rest. A session grows with the number of distinct values.

## How it works

Each detector is a hand-written scanner that looks for a rare anchor, such as `@`, `://` or a digit, and then checks what surrounds it. None reads the same text more than a few times, so no input makes them slow. Checks go as far as the data allows: Luhn and network prefixes for cards, region, date and ISO 7064 check character for resident IDs, decoding for Basic credentials.

Matches of different detectors can overlap. Dropping one of them could leave part of a value visible, so veil joins them into one match that covers all. It gets the kind of the longest, and of equally long ones the kind of the detector that comes first; secrets come before personal data. If a match was joined, or holds something an earlier detector found, `Mask` hides it completely instead of using a mask that shows a part.

A placeholder is `[`, the kind in upper case, `_`, a number and `]`. It has no character that JSON escapes, and no bracket inside, so two placeholders cannot overlap. Because `Protect` replaces everything in the user's text that has this form, any placeholder in protected text was issued by the session, and restoring is exact for every input, invalid UTF-8 included.

Numbers are issued without gaps. A `Restorer` can therefore tell from the beginning of a placeholder whether an issued one can still follow: `[T` is released at once if no kind starts with T, and `[EMAIL_20` if there are twelve addresses. It never holds back as much as the longest placeholder.

## API at a glance

| Task | API |
| --- | --- |
| Mask a known value | `Mask`, `MaskEmail`, `MaskPhone`, `MaskResidentID`, `MaskCard`, `MaskToken` |
| Scan text | `NewScanner`, `Scanner.Find`, `Scanner.Mask`, `Scanner.Replace`, `Match` |
| Choose detectors | `Secrets`, `Personal`, `PrivateKeys`, `JWTs`, `Credentials`, `APIKeys`, `URLPasswords`, `Assignments`, `Emails`, `ResidentIDs`, `Cards`, `Phones`, `IPs` |
| Add detectors | `Detector`, `Regexp` |
| Redact structured data | `NewRedactor`, `Rules`, `DefaultKeys`, `Redactor.Redact`, `Redactor.HidesKey`, `Redacted` |
| Placeholders | `NewSession`, `Session.Protect`, `Session.Restore`, `Session.RestoreJSON`, `Session.Unknown`, `Session.Len` |
| Streams | `Session.Stream`, `Session.StreamJSON`, `Restorer.Push`, `Restorer.Flush` |
| Move a session | `Session.Export`, `ImportSession` |
| Errors | `ErrInvalid` |

## Development

`make check` checks formatting and module metadata, vets, runs shuffled race tests, enforces 95% statement coverage, runs the examples and fuzzes for a few seconds each. To fuzz for longer, run `make fuzz FUZZTIME=1m`; `make bench` runs the benchmarks.

The tests compare the detectors with regular expressions in common use and require that everything those hide is hidden, on tens of thousands of random texts and in `FuzzCovers`. `FuzzSession` checks that restoring protected text gives the original, for any text, and that a stream cut into single bytes and at random gives the same as the whole; `FuzzStream` does so for arbitrary replies. The joining of matches is checked against a byte-by-byte reference, and `TestLinear` scans 128 KiB of each of some forty patterns meant to provoke repeated work. `TestRedactRandom` builds nested values with a marked secret at every place that must be hidden and searches the copies for it.

## Versioning

veil follows [semantic versioning](https://semver.org/). Minor releases before v1.0 may change the API. Changes are listed in the [changelog](CHANGELOG.md).

## Contributing

Questions, bug reports and pull requests are welcome. See the [contributing guide](https://github.com/luminyra/.github/blob/main/CONTRIBUTING.md) and [security policy](https://github.com/luminyra/.github/blob/main/SECURITY.md).

veil is released under the [MIT License](LICENSE).
