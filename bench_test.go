package veil

import (
	"strings"
	"testing"
)

const benchLine = "2026-12-23T10:00:00Z INFO request served method=GET path=/v1/items/42 status=200 duration=1.2ms user=u_18 trace=4bf92f3577b34da6a3ce929d0e0e4736\n"

const benchHits = "ada@example.com called +14155550123 with password=tulip-42 from 203.0.113.7, card 4111 1111 1111 1111\n"

func benchText(size int) string {
	return strings.Repeat(strings.Repeat(benchLine, 9)+benchHits, size/(9*len(benchLine)+len(benchHits))+1)
}

func BenchmarkFind(b *testing.B) {
	text := benchText(64 << 10)
	run := func(name string, detectors ...Detector) {
		s, err := NewScanner(detectors...)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(text)))
			b.ReportAllocs()
			for b.Loop() {
				s.Find(text)
			}
		})
	}
	run("all")
	for _, d := range append(Secrets(), Personal()...) {
		run(d.Kind, d)
	}
}

func BenchmarkMaskLine(b *testing.B) {
	s := defaultScanner()
	b.ReportAllocs()
	for b.Loop() {
		s.Mask(benchLine)
	}
}

func BenchmarkRedactMap(b *testing.B) {
	r := newRedactor(b, Rules{})
	event := map[string]any{"user": "u1", "password": "x", "items": []any{map[string]any{"sku": "a", "n": 3.0}, map[string]any{"sku": "b", "n": 4.0}}, "note": benchHits}
	b.ReportAllocs()
	for b.Loop() {
		r.Redact(event)
	}
}

func BenchmarkSession(b *testing.B) {
	text := benchText(16 << 10)
	s := NewSession(nil)
	protected := s.Protect(text)
	b.Run("Protect", func(b *testing.B) {
		b.SetBytes(int64(len(text)))
		for b.Loop() {
			s.Protect(text)
		}
	})
	b.Run("Restore", func(b *testing.B) {
		b.SetBytes(int64(len(protected)))
		for b.Loop() {
			s.Restore(protected)
		}
	})
	b.Run("Stream", func(b *testing.B) {
		b.SetBytes(int64(len(protected)))
		for b.Loop() {
			r := s.Stream()
			for i := 0; i < len(protected); i += 4 {
				r.Push(protected[i:min(len(protected), i+4)])
			}
			r.Flush()
		}
	})
}
