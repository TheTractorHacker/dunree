package statistic

import (
	"math/rand"
	"testing"
)

func BenchmarkStripMarkup(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		stripMarkup("https://www.example.com/search/results/page-2")
	}
}

// The shortcut answers exactly what the sanitiser would
func TestStripMarkupShortcutMatchesSanitiser(t *testing.T) {
	const alphabet = "abcXYZ019 \t\r\n\x00<>&'\"/?=#%;:.-_~+*()[]{}|\\^`!$,@\x7f\x80\xc3\xa9"
	rng := rand.New(rand.NewSource(1))
	for n := 0; n < 20000; n++ {
		buf := make([]byte, rng.Intn(20))
		for i := range buf {
			buf[i] = alphabet[rng.Intn(len(alphabet))]
		}
		s := string(buf)
		if got, want := stripMarkup(s), refererMarkupPolicy.Sanitize(s); got != want {
			t.Fatalf("%q: %q, sanitiser says %q", s, got, want)
		}
	}
	if allocs := testing.AllocsPerRun(100, func() { stripMarkup("https://example.com/a") }); allocs != 0 {
		t.Fatalf("a plain address costs %v allocations", allocs)
	}
}
