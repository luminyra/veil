// Package veil hides personal data and secrets, and can lift the veil again.
// It masks known values, finds such values in free text, redacts structured
// data, and swaps values for placeholders that a language model can work with
// and that turn back into the originals in its reply.
//
// # Masking known values
//
// [MaskEmail], [MaskPhone], [MaskResidentID], [MaskCard], [MaskToken] and
// [Mask] shorten one value for display. A value too short or too odd to mask
// is hidden completely, never returned as it was.
//
// # Finding values in text
//
// A [Scanner] runs [Detector] values over text. [Secrets] and [Personal]
// return the built-in ones, and [Regexp] or a function makes a custom one.
// [Scanner.Find] reports byte offsets, [Scanner.Mask] and [Scanner.Replace]
// rewrite the text. Matches never overlap: overlapping ones are joined, so
// that every byte any detector found is hidden.
//
// # Redacting structured data
//
// A [Redactor] returns a deep copy of a value, whether a map[string]any, raw
// JSON, a struct or a mix of them, with values hidden by key suffix, by path,
// by struct tag and by the scanner. What it cannot look into is left out of
// the copy rather than passed on.
//
// # Reversible placeholders
//
// A [Session] belongs to one conversation. [Session.Protect] replaces each
// value with a placeholder such as [EMAIL_1], and [Session.Restore] puts the
// values back. [Session.Stream] restores a reply that arrives in arbitrary
// chunks, and the JSON variants escape values for use inside JSON strings.
//
// Detection is by pattern and checksum. It has false positives and false
// negatives, which the documentation of each detector states; do not treat
// text as anonymous because veil has processed it.
package veil
