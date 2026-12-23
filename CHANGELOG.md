# Changelog

All notable changes to this project are documented in this file. The format
is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this
project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-23

Released as `v0.1.0`.

### Added

- `MaskEmail`, `MaskPhone`, `MaskResidentID`, `MaskCard`, `MaskToken` and the generic `Mask` shorten a known value for display. A value too short or too odd to mask is hidden completely.
- `Scanner` finds values in free text and reports byte offsets. `Secrets` detects PEM private keys, JWTs, Bearer and Basic credentials, API keys with well-known prefixes, passwords in URLs and values assigned to secret names; `Personal` detects email addresses, PRC resident identity numbers with a valid check character, bank card numbers with a valid Luhn digit, phone numbers and IP addresses. `Regexp` and the `Detector` struct add custom ones. Overlapping matches are joined, so every byte a detector found is covered. `Scanner.Mask` and `Scanner.Replace` rewrite the text.
- `Redactor.Redact` returns a redacted deep copy of maps, slices, structs and raw JSON, of the same type as its argument. It hides values by key suffix, dotted path, the struct tags `veil` and `secret:"true"`, and what the scanner finds in strings, whole numbers and map keys. What it cannot look into is left out of the copy.
- `Session` replaces the values in a conversation with stable placeholders such as `[EMAIL_1]` and restores them exactly. `Session.Stream` restores a reply that arrives in arbitrary chunks and holds back only what could still become an issued placeholder. `Session.RestoreJSON` and `Session.StreamJSON` escape values for JSON strings, `Session.Unknown` lists placeholders a model made up, and `Session.Export` and `ImportSession` move a session to another process. A session does not show its values through fmt, slog or JSON.
