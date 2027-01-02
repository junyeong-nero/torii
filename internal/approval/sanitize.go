package approval

import (
	"strings"
	"unicode/utf8"
)

// SanitizeTerminal strips ANSI/VT escape sequences, C0/C1 control characters,
// and Unicode BiDi override/isolate format runes so untrusted text cannot
// spoof, clear, overwrite, or inject terminal/dialog control sequences.
func SanitizeTerminal(s string) string {
	return sanitizeTerminal(s, " ")
}

func sanitizeTerminal(s, newlineReplacement string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))

	for i := 0; i < len(s); {
		c := s[i]

		// 7-bit ESC sequences (CSI, OSC, DCS/SOS/PM/APC, nF, 2-byte Fe/Fp/Fs).
		if c == 0x1b {
			i = skipESCSequence(s, i)
			continue
		}

		// Raw invalid-UTF-8 8-bit CSI (0x9b) or OSC (0x9d).
		if c == 0x9b {
			i = skipCSIParams(s, i+1)
			continue
		}
		if c == 0x9d {
			i = skipStringSequence(s, i+1)
			continue
		}

		// Fast ASCII path.
		if c < utf8.RuneSelf {
			switch c {
			case '\r':
				if i+1 < len(s) && s[i+1] == '\n' {
					b.WriteString(newlineReplacement)
					i += 2
				} else {
					b.WriteByte(' ')
					i++
				}
			case '\n':
				b.WriteString(newlineReplacement)
				i++
			case '\t':
				b.WriteByte(' ')
				i++
			default:
				if c >= 0x20 && c != 0x7f {
					b.WriteByte(c)
				}
				i++
			}
			continue
		}

		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			// Skip invalid raw bytes (including raw C1 bytes 0x80..0x9f).
			i++
			continue
		}

		// UTF-8 encoded 8-bit CSI (U+009B) and OSC (U+009D).
		if r == 0x009b {
			i = skipCSIParams(s, i+size)
			continue
		}
		if r == 0x009d {
			i = skipStringSequence(s, i+size)
			continue
		}

		i += size
		if r == 0x2028 || r == 0x2029 {
			b.WriteString(newlineReplacement)
			continue
		}
		if isBlockedControlOrBiDi(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func skipESCSequence(s string, start int) int {
	i := start + 1
	if i >= len(s) {
		return i
	}
	switch s[i] {
	case '[':
		// CSI: ESC [ [0-?]* [ -/]* [@-~]
		return skipCSIParams(s, i+1)
	case ']':
		// OSC: ESC ] ... (BEL | ST)
		return skipStringSequence(s, i+1)
	case 'P', 'X', '^', '_':
		// DCS / SOS / PM / APC: ESC <ch> ... ST
		return skipStringSequence(s, i+1)
	}
	// nF sequence: ESC [0x20..0x2f]+ [0x30..0x7e]
	if s[i] >= 0x20 && s[i] <= 0x2f {
		for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2f {
			i++
		}
		if i < len(s) && s[i] >= 0x30 && s[i] <= 0x7e {
			i++
		}
		return i
	}
	// Standard 2-byte Fe/Fp/Fs ESC sequence (e.g., ESC c, ESC 7, ESC M).
	if s[i] >= 0x30 && s[i] <= 0x7e {
		return i + 1
	}
	// Standalone ESC before control/non-ASCII byte.
	return i
}

func skipCSIParams(s string, i int) int {
	for i < len(s) && s[i] >= 0x30 && s[i] <= 0x3f {
		i++
	}
	for i < len(s) && s[i] >= 0x20 && s[i] <= 0x2f {
		i++
	}
	if i < len(s) && s[i] >= 0x40 && s[i] <= 0x7e {
		i++
	}
	return i
}

func skipStringSequence(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case 0x07: // BEL
			return i + 1
		case 0x1b:
			if i+1 < len(s) && s[i+1] == '\\' { // ST (ESC \)
				return i + 2
			}
			// Nested ESC starts a new sequence; stop before it.
			return i
		case 0x9c: // raw 8-bit ST
			return i + 1
		case '\r', '\n':
			// Stop at line breaks for unterminated sequences so subsequent lines aren't swallowed silently,
			// while still removing the opening escape sequence.
			return i
		}
		if s[i] == 0xc2 && i+1 < len(s) && s[i+1] == 0x9c { // UTF-8 U+009C ST
			return i + 2
		}
		i++
	}
	return i
}

func isBlockedControlOrBiDi(r rune) bool {
	if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
		return true
	}
	switch {
	case r == 0x061c: // ARABIC LETTER MARK
		return true
	case r == 0x200e || r == 0x200f: // LRM, RLM
		return true
	case r >= 0x202a && r <= 0x202e: // LRE, RLE, PDF, LRO, RLO
		return true
	case r >= 0x2066 && r <= 0x2069: // LRI, RLI, FSI, PDI
		return true
	}
	return false
}
