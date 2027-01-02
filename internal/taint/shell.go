package taint

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// ExtractNormalizedToolText recursively unmarshals JSON tool arguments and joins
// all decoded string values so JSON escapes (\/ and \uXXXX) cannot bypass inspection.
// If raw is not valid JSON or contains no string values, raw is returned unchanged.
func ExtractNormalizedToolText(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return raw
	}
	var parts []string
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			if x != "" {
				parts = append(parts, x)
			}
		case []any:
			for _, elem := range x {
				walk(elem)
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(x[k])
			}
		}
	}
	walk(parsed)
	if len(parts) == 0 {
		return raw
	}
	return strings.Join(parts, "\n")
}

// ExtractShellCommandText extracts ALL string values recursively from JSON shell tool
// arguments, keeping primary command + sibling args combined cleanly while preserving
// sibling fields such as cwd, env, and stdin as separate lines.
func ExtractShellCommandText(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var parsed any
	if err := json.Unmarshal([]byte(trimmed), &parsed); err != nil {
		return raw
	}

	collectStrings := func(v any, joiner string) string {
		var vals []string
		var walk func(x any)
		walk = func(x any) {
			switch cur := x.(type) {
			case string:
				if cur != "" {
					vals = append(vals, cur)
				}
			case []any:
				for _, elem := range cur {
					walk(elem)
				}
			case map[string]any:
				keys := make([]string, 0, len(cur))
				for k := range cur {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					walk(cur[k])
				}
			}
		}
		walk(v)
		return strings.Join(vals, joiner)
	}

	switch root := parsed.(type) {
	case string:
		return root
	case []any:
		if s := collectStrings(root, " "); s != "" {
			return s
		}
		return raw
	case map[string]any:
		keyByLower := make(map[string]string, len(root))
		for k := range root {
			lk := strings.ToLower(k)
			if _, exists := keyByLower[lk]; !exists {
				keyByLower[lk] = k
			}
		}

		used := make(map[string]bool)
		var lines []string

		// Extract primary command field first, combining sibling "args" when present.
		primaryCmd := ""
		for _, pk := range []string{"command", "commandline", "cmd", "script"} {
			if origKey, ok := keyByLower[pk]; ok {
				used[origKey] = true
				val := root[origKey]
				if _, isSlice := val.([]any); isSlice {
					primaryCmd = collectStrings(val, " ")
				} else {
					primaryCmd = collectStrings(val, "\n")
				}
				break
			}
		}
		if argsKey, ok := keyByLower["args"]; ok {
			used[argsKey] = true
			if argsStr := collectStrings(root[argsKey], " "); argsStr != "" {
				if primaryCmd != "" {
					primaryCmd = primaryCmd + " " + argsStr
				} else {
					primaryCmd = argsStr
				}
			}
		}
		if primaryCmd != "" {
			lines = append(lines, primaryCmd)
		}

		// Preserve all remaining sibling fields (cwd, env, stdin, working_directory, etc.).
		restKeys := make([]string, 0, len(root))
		for k := range root {
			if !used[k] {
				restKeys = append(restKeys, k)
			}
		}
		sort.Strings(restKeys)
		for _, k := range restKeys {
			if s := collectStrings(root[k], "\n"); s != "" {
				lines = append(lines, s)
			}
		}
		if len(lines) == 0 {
			return raw
		}
		return strings.Join(lines, "\n")
	default:
		return raw
	}
}

// StripShellComments removes unquoted POSIX shell comments (# ... until newline)
// so trailing decoys like "# http://localhost" cannot poison host trust checks.
func StripShellComments(cmd string) string {
	if !strings.Contains(cmd, "#") {
		return cmd
	}
	var out strings.Builder
	out.Grow(len(cmd))

	const (
		stUnquoted = iota
		stSingle
		stDouble
		stAnsiC
	)
	state := stUnquoted
	n := len(cmd)

	for i := 0; i < n; i++ {
		c := cmd[i]
		switch state {
		case stUnquoted:
			if c == '\\' && i+1 < n {
				out.WriteByte(c)
				out.WriteByte(cmd[i+1])
				i++
				continue
			}
			if c == '$' && i+1 < n && cmd[i+1] == '\'' {
				state = stAnsiC
				out.WriteByte(c)
				out.WriteByte('\'')
				i++
				continue
			}
			if c == '\'' {
				state = stSingle
				out.WriteByte(c)
				continue
			}
			if c == '"' {
				state = stDouble
				out.WriteByte(c)
				continue
			}
			if c == '#' {
				// In POSIX shell, '#' starts a comment only at the start of a word.
				isWordStart := i == 0
				if !isWordStart {
					prev := cmd[i-1]
					isWordStart = prev == ' ' || prev == '\t' || prev == '\n' || prev == '\r' ||
						prev == ';' || prev == '&' || prev == '|' || prev == '('
				}
				if isWordStart {
					for i < n && cmd[i] != '\n' {
						i++
					}
					if i < n && cmd[i] == '\n' {
						out.WriteByte('\n')
					}
					continue
				}
			}
			out.WriteByte(c)
		case stSingle:
			out.WriteByte(c)
			if c == '\'' {
				state = stUnquoted
			}
		case stDouble:
			if c == '\\' && i+1 < n {
				out.WriteByte(c)
				out.WriteByte(cmd[i+1])
				i++
				continue
			}
			out.WriteByte(c)
			if c == '"' {
				state = stUnquoted
			}
		case stAnsiC:
			if c == '\\' && i+1 < n {
				out.WriteByte(c)
				out.WriteByte(cmd[i+1])
				i++
				continue
			}
			out.WriteByte(c)
			if c == '\'' {
				state = stUnquoted
			}
		}
	}
	return out.String()
}

// SplitShellSegments splits a shell command into individual command segments on
// unquoted separators (;, &&, ||, |, standalone &, and newline).
func SplitShellSegments(cmd string) []string {
	var segs []string
	var cur strings.Builder

	const (
		stUnquoted = iota
		stSingle
		stDouble
		stAnsiC
	)
	state := stUnquoted
	n := len(cmd)

	flush := func() {
		s := strings.TrimSpace(cur.String())
		if s != "" {
			segs = append(segs, s)
		}
		cur.Reset()
	}

	for i := 0; i < n; i++ {
		c := cmd[i]
		switch state {
		case stUnquoted:
			if c == '\\' && i+1 < n {
				cur.WriteByte(c)
				cur.WriteByte(cmd[i+1])
				i++
				continue
			}
			if c == '$' && i+1 < n && cmd[i+1] == '\'' {
				state = stAnsiC
				cur.WriteByte(c)
				cur.WriteByte('\'')
				i++
				continue
			}
			if c == '\'' {
				state = stSingle
				cur.WriteByte(c)
				continue
			}
			if c == '"' {
				state = stDouble
				cur.WriteByte(c)
				continue
			}
			switch c {
			case ';', '\n':
				flush()
				continue
			case '|':
				if i+1 < n && cmd[i+1] == '|' {
					i++
				}
				flush()
				continue
			case '&':
				if i+1 < n && cmd[i+1] == '&' {
					i++
					flush()
					continue
				}
				// Preserve redirections like 2>&1, <&0, and &>/dev/null.
				prevRedir := i > 0 && (cmd[i-1] == '>' || cmd[i-1] == '<')
				nextRedir := i+1 < n && cmd[i+1] == '>'
				if !prevRedir && !nextRedir {
					flush()
					continue
				}
			}
			cur.WriteByte(c)
		case stSingle:
			cur.WriteByte(c)
			if c == '\'' {
				state = stUnquoted
			}
		case stDouble:
			if c == '\\' && i+1 < n {
				cur.WriteByte(c)
				cur.WriteByte(cmd[i+1])
				i++
				continue
			}
			cur.WriteByte(c)
			if c == '"' {
				state = stUnquoted
			}
		case stAnsiC:
			if c == '\\' && i+1 < n {
				cur.WriteByte(c)
				cur.WriteByte(cmd[i+1])
				i++
				continue
			}
			cur.WriteByte(c)
			if c == '\'' {
				state = stUnquoted
			}
		}
	}
	flush()
	return segs
}

var (
	shellHexEscapeRe   = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	shellOctalEscapeRe = regexp.MustCompile(`\\0?([0-3][0-7]{2})`)
	base64CandidateRe  = regexp.MustCompile(`[A-Za-z0-9+/_-]{16,}={0,2}`)
)

func isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isOctalDigit(b byte) bool {
	return b >= '0' && b <= '7'
}

func hasClosingQuote(s string, start int, quote byte, allowEscape bool) bool {
	for i := start; i < len(s); i++ {
		if allowEscape && s[i] == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if s[i] == quote {
			return true
		}
	}
	return false
}

// unquoteShellPass performs one POSIX shell de-quoting & unescaping pass:
//   - unquoted backslash escapes (\r, \n, \t, \x, \., \/, \-, etc.) resolve to the literal char,
//     while line continuations (\<LF>) are removed and actual decoded newlines are preserved;
//   - ANSI-C $'...' decodes \xNN, \NNN octal, \uNNNN, and standard C escapes;
//   - balanced '...' and "..." quote delimiters are stripped to collapse boundary quote-splitting.
func unquoteShellPass(s string, unescapeUnquoted bool) string {
	var out strings.Builder
	out.Grow(len(s))

	const (
		stUnquoted = iota
		stSingle
		stDouble
		stAnsiC
	)
	state := stUnquoted
	n := len(s)

	for i := 0; i < n; i++ {
		c := s[i]
		switch state {
		case stUnquoted:
			if c == '\\' && unescapeUnquoted && i+1 < n {
				next := s[i+1]
				if next == '\n' {
					i++
					continue
				}
				if next == '\r' && i+2 < n && s[i+2] == '\n' {
					i += 2
					continue
				}
				out.WriteByte(next)
				i++
				continue
			}
			if c == '$' && i+1 < n && s[i+1] == '\'' && hasClosingQuote(s, i+2, '\'', true) {
				state = stAnsiC
				i++
				continue
			}
			if c == '\'' && hasClosingQuote(s, i+1, '\'', false) {
				state = stSingle
				continue
			}
			if c == '"' && hasClosingQuote(s, i+1, '"', true) {
				state = stDouble
				continue
			}
			out.WriteByte(c)

		case stSingle:
			if c == '\'' {
				state = stUnquoted
				continue
			}
			out.WriteByte(c)

		case stDouble:
			if c == '"' {
				state = stUnquoted
				continue
			}
			if c == '\\' && i+1 < n {
				next := s[i+1]
				switch next {
				case '$', '`', '"', '\\':
					out.WriteByte(next)
					i++
					continue
				case '\n':
					i++
					continue
				}
			}
			out.WriteByte(c)

		case stAnsiC:
			if c == '\'' {
				state = stUnquoted
				continue
			}
			if c == '\\' && i+1 < n {
				next := s[i+1]
				switch next {
				case 'n':
					out.WriteByte('\n')
					i++
					continue
				case 'r':
					out.WriteByte('\r')
					i++
					continue
				case 't':
					out.WriteByte('\t')
					i++
					continue
				case '\\', '\'', '"':
					out.WriteByte(next)
					i++
					continue
				case 'x', 'X':
					j := i + 2
					for j < n && j < i+4 && isHexDigit(s[j]) {
						j++
					}
					if j > i+2 {
						if v, err := strconv.ParseUint(s[i+2:j], 16, 8); err == nil && ((v >= 0x20 && v <= 0x7e) || v == '\n' || v == '\r' || v == '\t') {
							out.WriteByte(byte(v))
							i = j - 1
							continue
						}
					}
				case 'u':
					j := i + 2
					for j < n && j < i+6 && isHexDigit(s[j]) {
						j++
					}
					if j > i+2 {
						if v, err := strconv.ParseUint(s[i+2:j], 16, 32); err == nil && v >= 0x20 && v <= 0x10ffff {
							out.WriteRune(rune(v))
							i = j - 1
							continue
						}
					}
				default:
					if isOctalDigit(next) {
						j := i + 1
						for j < n && j < i+4 && isOctalDigit(s[j]) {
							j++
						}
						if v, err := strconv.ParseUint(s[i+1:j], 8, 16); err == nil && v <= 0xff && ((v >= 0x20 && v <= 0x7e) || v == '\n' || v == '\r' || v == '\t') {
							out.WriteByte(byte(v))
							i = j - 1
							continue
						}
					}
				}
			}
			out.WriteByte(c)
		}
	}
	return out.String()
}

func decodePrintableEscapes(s string) string {
	out := s
	if strings.Contains(out, `\x`) {
		out = shellHexEscapeRe.ReplaceAllStringFunc(out, func(m string) string {
			v, err := strconv.ParseUint(m[2:], 16, 8)
			if err != nil || v < 0x20 || v > 0x7e {
				return m
			}
			return string(byte(v))
		})
	}
	if strings.Contains(out, `\`) {
		out = shellOctalEscapeRe.ReplaceAllStringFunc(out, func(m string) string {
			sub := shellOctalEscapeRe.FindStringSubmatch(m)
			if len(sub) < 2 {
				return m
			}
			v, err := strconv.ParseUint(sub[1], 8, 16)
			if err != nil || v < 0x20 || v > 0x7e {
				return m
			}
			return string(byte(v))
		})
	}
	return out
}

// DeobfuscateShell applies POSIX shell unquoting/backslash-unescaping, ANSI-C $'...'
// decoding, and quoted \xNN/\NNN escape decoding so obfuscated commands surface cleanly.
func DeobfuscateShell(cmd string) string {
	if cmd == "" {
		return ""
	}
	// Pass 1: full POSIX unquoting + unquoted backslash escape stripping + ANSI-C $'...'.
	norm := unquoteShellPass(cmd, true)
	// Pass 2: decode quoted hex/octal escapes (e.g. printf '\x63\x75\x72\x6c').
	norm = decodePrintableEscapes(norm)
	// Pass 3: unwrap one additional layer of nested shell quotes/escapes (e.g. bash -c "c'u'r'l ..." or bash -c 'cu\rl ...').
	if norm != cmd && strings.ContainsAny(norm, `'"\`) {
		next := unquoteShellPass(norm, true)
		if next != norm {
			norm = decodePrintableEscapes(next)
		}
	}
	return norm
}

func isMostlyPrintable(b []byte) bool {
	if len(b) < 4 {
		return false
	}
	printable := 0
	for _, c := range b {
		if (c >= 0x20 && c <= 0x7e) || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return printable*10 >= len(b)*8
}

func decodeBase64Token(tok string) (string, bool) {
	trimmed := strings.TrimRight(tok, "=")
	if len(trimmed) < 12 {
		return "", false
	}
	decoders := []func() ([]byte, error){
		func() ([]byte, error) { return base64.StdEncoding.DecodeString(tok) },
		func() ([]byte, error) { return base64.RawStdEncoding.DecodeString(trimmed) },
		func() ([]byte, error) { return base64.URLEncoding.DecodeString(tok) },
		func() ([]byte, error) { return base64.RawURLEncoding.DecodeString(trimmed) },
	}
	for _, dec := range decoders {
		if b, err := dec(); err == nil && isMostlyPrintable(b) {
			return string(b), true
		}
	}
	return "", false
}

// DecodeShellBase64Payloads searches normalized and raw shell command text for base64
// payloads (Std, RawStd, URL, RawURL) when base64 decoding is referenced, filtering
// non-base64 tokens before capping generously so decoy tokens cannot exhaust the scan.
func DecodeShellBase64Payloads(raw, norm string) []string {
	lower := strings.ToLower(norm)
	if !strings.Contains(lower, "base64") && !strings.Contains(lower, "b64decode") && !strings.Contains(lower, "atob") {
		return nil
	}
	const (
		maxCandidates = 512
		maxDecoded    = 64
	)
	seenTok := make(map[string]struct{})
	seenDec := make(map[string]struct{})
	var decoded []string

	scan := func(src string) {
		for _, tok := range base64CandidateRe.FindAllString(src, maxCandidates) {
			if len(decoded) >= maxDecoded {
				return
			}
			if _, dup := seenTok[tok]; dup {
				continue
			}
			seenTok[tok] = struct{}{}
			if d, ok := decodeBase64Token(tok); ok {
				if _, dup := seenDec[d]; !dup {
					seenDec[d] = struct{}{}
					decoded = append(decoded, d)
				}
			}
		}
	}
	scan(norm)
	if raw != norm && len(decoded) < maxDecoded {
		scan(raw)
	}
	return decoded
}

// NormalizeShellArgs extracts all JSON shell argument strings, strips unquoted shell
// comments, de-obfuscates POSIX quotes/escapes/ANSI-C/hex/octal, and appends decoded
// inline base64 payloads.
func NormalizeShellArgs(raw string) string {
	extracted := ExtractShellCommandText(raw)
	uncommented := StripShellComments(extracted)
	norm := DeobfuscateShell(uncommented)
	if decoded := DecodeShellBase64Payloads(uncommented, norm); len(decoded) > 0 {
		deobfDecoded := make([]string, 0, len(decoded))
		for _, d := range decoded {
			deobfDecoded = append(deobfDecoded, DeobfuscateShell(StripShellComments(d)))
		}
		norm += "\n" + strings.Join(deobfDecoded, "\n")
	}
	return norm
}
