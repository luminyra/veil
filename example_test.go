package veil_test

import (
	"encoding/json"
	"fmt"
	"log"
	"log/slog"
	"os"
	"regexp"

	"github.com/luminyra/veil"
)

func Example() {
	session := veil.NewSession(nil)
	prompt := session.Protect("Tell ada@example.com that +1 415 555 0123 called. The door code is password=tulip-42.")
	fmt.Println(prompt)

	// The model sees only placeholders, and its reply arrives in chunks.
	stream := session.Stream()
	for _, chunk := range []string{"Dear [EM", "AIL_1], please call [PHONE", "_1", "] back."} {
		fmt.Print(stream.Push(chunk))
	}
	fmt.Println(stream.Flush())
	// Output:
	// Tell [EMAIL_1] that [PHONE_1] called. The door code is password=[SECRET_1]
	// Dear ada@example.com, please call +1 415 555 0123 back.
}

func ExampleMask() {
	fmt.Println(veil.Mask("13800138000", 3, 4))
	fmt.Println(veil.Mask("张三", 1, 0))
	fmt.Println(veil.Mask("4711", 2, 2)) // nothing would be hidden
	// Output:
	// 138****8000
	// 张*
	// ****
}

func ExampleMaskEmail() {
	fmt.Println(veil.MaskEmail("ada@example.com"))
	fmt.Println(veil.MaskEmail("not an address"))
	// Output:
	// a***@example.com
	// ***
}

func ExampleMaskPhone() {
	fmt.Println(veil.MaskPhone("+8613800138000"))
	fmt.Println(veil.MaskPhone("+1 (415) 555-0123"))
	// Output:
	// +86*******8000
	// +1 (4**) ***-0123
}

func ExampleMaskResidentID() {
	fmt.Println(veil.MaskResidentID("11010519491231002X"))
	// Output: 1****************X
}

func ExampleMaskCard() {
	fmt.Println(veil.MaskCard("4111 1111 1111 1111"))
	// Output: **** **** **** 1111
}

func ExampleMaskToken() {
	fmt.Println(veil.MaskToken("sk-abcdefghijklmnop"))
	// Output: ****mnop
}

func ExampleScanner() {
	scanner, err := veil.NewScanner()
	if err != nil {
		log.Fatal(err)
	}
	line := "ada@example.com from 203.0.113.7: GET /?access_token=t0psecret failed: postgres://app:hunter2@db/app refused"
	for _, m := range scanner.Find(line) {
		fmt.Println(m.Kind, m.Start, m.End)
	}
	fmt.Println(scanner.Mask(line))
	// Output:
	// email 0 15
	// ip 21 32
	// secret 53 62
	// password 86 93
	// a***@example.com from [REDACTED:ip]: GET /?access_token=[REDACTED:secret] failed: postgres://app:[REDACTED:password]@db/app refused
}

func ExampleScanner_Replace() {
	scanner, err := veil.NewScanner(veil.Emails())
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(scanner.Replace("ada@example.com wrote", func(m veil.Match) string { return "<" + m.Kind + ">" }))
	// Output: <email> wrote
}

func ExampleRegexp() {
	order := veil.Regexp("order", regexp.MustCompile(`\border (\d{1,12})\b`))
	order.Mask = func(value string) string { return veil.Mask(value, 0, 2) }
	scanner, err := veil.NewScanner(append(veil.Secrets(), order)...)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(scanner.Mask("order 20261223 token=abc"))
	// Output: order ******23 token=[REDACTED:secret]
}

func ExampleRedactor_Redact() {
	redactor, err := veil.NewRedactor(veil.Rules{
		Keys:  []string{"ssn"},
		Paths: []string{"items.price"},
		Allow: []string{"next_page_token"},
	})
	if err != nil {
		log.Fatal(err)
	}
	event := map[string]any{
		"user_ssn":        "078-05-1120",
		"X-Api-Key":       "k1",
		"next_page_token": "p2",
		"note":            "mail ada@example.com",
		"items":           []any{map[string]any{"sku": "A1", "price": 20}},
	}
	out, _ := json.MarshalIndent(redactor.Redact(event), "", "  ")
	fmt.Println(string(out))
	fmt.Println(event["note"])
	// Output:
	// {
	//   "X-Api-Key": "[REDACTED]",
	//   "items": [
	//     {
	//       "price": "[REDACTED]",
	//       "sku": "A1"
	//     }
	//   ],
	//   "next_page_token": "p2",
	//   "note": "mail a***@example.com",
	//   "user_ssn": "[REDACTED]"
	// }
	// mail ada@example.com
}

func ExampleRedactor_Redact_struct() {
	type User struct {
		Name     string
		Email    string `veil:"email"`
		Mobile   string `veil:"phone"`
		Password string // hidden for its name
		Notes    string `veil:"redact"`
		session  string // unexported, so missing in the copy
	}
	redactor, err := veil.NewRedactor(veil.Rules{})
	if err != nil {
		log.Fatal(err)
	}
	user := User{"Ada", "ada@example.com", "+8613800138000", "hunter2", "likes tulips", "s1"}
	fmt.Printf("%+v\n", redactor.Redact(user))
	// Output:
	// {Name:Ada Email:a***@example.com Mobile:+86*******8000 Password:[REDACTED] Notes:[REDACTED] session:}
}

func ExampleRedactor_HidesKey() {
	redactor, err := veil.NewRedactor(veil.Rules{})
	if err != nil {
		log.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			switch {
			case len(groups) == 0 && (a.Key == slog.TimeKey || a.Key == slog.LevelKey):
				if a.Key == slog.TimeKey {
					return slog.Attr{}
				}
				return a
			case redactor.HidesKey(a.Key):
				return slog.String(a.Key, veil.Redacted)
			}
			return slog.Any(a.Key, redactor.Redact(a.Value.Any()))
		},
	}))
	logger.Info("sign-in by ada@example.com", "refresh_token", "r1", "attempts", 3, "error", fmt.Errorf("bad password=%s", "tulip"))
	// Output:
	// level=INFO msg="sign-in by a***@example.com" refresh_token=[REDACTED] attempts=3 error="bad password=[REDACTED:secret]"
}

func ExampleSession_RestoreJSON() {
	scanner, err := veil.NewScanner(veil.Assignments())
	if err != nil {
		log.Fatal(err)
	}
	session := veil.NewSession(scanner)
	fmt.Println(session.Protect(`Log in with password='say "hi"'`))

	// The arguments of a tool call are JSON text, so the quotes are escaped.
	arguments := `{"user":"ada","password":"[SECRET_1]"}`
	if unknown := session.Unknown(arguments); len(unknown) > 0 {
		log.Fatalf("the model made up %v", unknown)
	}
	fmt.Println(session.RestoreJSON(arguments))
	// Output:
	// Log in with password='[SECRET_1]'
	// {"user":"ada","password":"say \"hi\""}
}

func ExampleSession_Unknown() {
	session := veil.NewSession(nil)
	session.Protect("write to ada@example.com")
	fmt.Println(session.Unknown("[EMAIL_1] or [EMAIL_2]?"))
	// Output: [[EMAIL_2]]
}

func ExampleImportSession() {
	first := veil.NewSession(nil)
	protected := first.Protect("write to ada@example.com")
	data := first.Export() // holds the address: encrypt it

	second, err := veil.ImportSession(nil, data)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(first)
	fmt.Println(second.Restore(protected))
	fmt.Println(second.Protect("bob@example.com and ada@example.com"))
	// Output:
	// veil.Session(1 values)
	// write to ada@example.com
	// [EMAIL_2] and [EMAIL_1]
}
