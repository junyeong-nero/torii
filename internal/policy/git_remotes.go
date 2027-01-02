package policy

import (
	"context"
	"fmt"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/junyeong-nero/torii/internal/taint"
)

const gitRemoteSnapshotTimeout = 2 * time.Second

// GitRemoteIdentity represents a normalized git remote URL or repository target.
type GitRemoteIdentity struct {
	Host      string // normalized host (e.g. "github.com")
	Path      string // lowercased path with leading/trailing '/' and ".git" stripped (e.g. "owner/repo")
	Canonical string // "host/path" lowercased (e.g. "github.com/owner/repo")
	Slug      string // "owner/repo" (or nested "group/sub/repo") when Path contains '/'
}

// GitRemotesSnapshot captures the git remotes present in the launch directory at startup.
type GitRemotesSnapshot struct {
	Dir    string                         // symlink-resolved launch directory, when available
	ByName map[string][]GitRemoteIdentity // remote name -> normalized identities
	Canon  map[string]struct{}            // normalized "host/path"
	Slugs  map[string]struct{}            // normalized "owner/repo" slugs
	Hosts  map[string]struct{}            // normalized hosts of startup remotes
}

// IsEmpty reports whether no startup git remotes were snapshotted.
func (s GitRemotesSnapshot) IsEmpty() bool {
	return len(s.ByName) == 0 && len(s.Canon) == 0
}

// Clone returns a deep copy of the snapshot so Engine state cannot be mutated externally.
func (s GitRemotesSnapshot) Clone() GitRemotesSnapshot {
	out := GitRemotesSnapshot{Dir: s.Dir}
	if len(s.ByName) > 0 {
		out.ByName = make(map[string][]GitRemoteIdentity, len(s.ByName))
		for k, v := range s.ByName {
			cp := make([]GitRemoteIdentity, len(v))
			copy(cp, v)
			out.ByName[k] = cp
		}
	}
	if len(s.Canon) > 0 {
		out.Canon = make(map[string]struct{}, len(s.Canon))
		for k := range s.Canon {
			out.Canon[k] = struct{}{}
		}
	}
	if len(s.Slugs) > 0 {
		out.Slugs = make(map[string]struct{}, len(s.Slugs))
		for k := range s.Slugs {
			out.Slugs[k] = struct{}{}
		}
	}
	if len(s.Hosts) > 0 {
		out.Hosts = make(map[string]struct{}, len(s.Hosts))
		for k := range s.Hosts {
			out.Hosts[k] = struct{}{}
		}
	}
	return out
}

func (s *GitRemotesSnapshot) addRemote(name string, id GitRemoteIdentity) {
	if s.ByName == nil {
		s.ByName = make(map[string][]GitRemoteIdentity)
	}
	if s.Canon == nil {
		s.Canon = make(map[string]struct{})
	}
	if s.Slugs == nil {
		s.Slugs = make(map[string]struct{})
	}
	if s.Hosts == nil {
		s.Hosts = make(map[string]struct{})
	}
	dup := false
	for _, existing := range s.ByName[name] {
		if existing.Canonical == id.Canonical {
			dup = true
			break
		}
	}
	if !dup {
		s.ByName[name] = append(s.ByName[name], id)
	}
	if id.Canonical != "" {
		s.Canon[id.Canonical] = struct{}{}
	}
	if id.Slug != "" {
		s.Slugs[id.Slug] = struct{}{}
	}
	if id.Host != "" {
		s.Hosts[id.Host] = struct{}{}
	}
}

// HasRemoteName reports whether name was present in the startup git remotes.
func (s GitRemotesSnapshot) HasRemoteName(name string) bool {
	if len(s.ByName) == 0 {
		return false
	}
	_, ok := s.ByName[name]
	return ok
}

// MatchesIdentity reports whether id matches a startup remote canonical identity.
func (s GitRemotesSnapshot) MatchesIdentity(id GitRemoteIdentity) bool {
	if id.Canonical == "" || len(s.Canon) == 0 {
		return false
	}
	_, ok := s.Canon[id.Canonical]
	return ok
}

// MatchesGHRepo reports whether a normalized gh host/slug matches a startup remote.
// When host is non-empty, both host and slug must match; otherwise slug alone is checked.
func (s GitRemotesSnapshot) MatchesGHRepo(host, slug string) bool {
	if slug == "" {
		return false
	}
	if host != "" {
		_, ok := s.Canon[host+"/"+slug]
		return ok
	}
	_, ok := s.Slugs[slug]
	return ok
}

func canonicalDir(dir string) string {
	d := strings.TrimSpace(dir)
	if d == "" {
		return ""
	}
	if abs, err := filepath.Abs(d); err == nil {
		d = abs
	}
	if resolved, err := filepath.EvalSymlinks(d); err == nil && resolved != "" {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(d)
}

// SnapshotGitRemotes runs `git -C <dir> remote -v` with a short timeout and returns
// the normalized remotes snapshot. If dir is not a git repository or git is unavailable,
// an empty snapshot (with Dir set) is returned gracefully.
func SnapshotGitRemotes(dir string) GitRemotesSnapshot {
	cleanDir := canonicalDir(dir)
	if cleanDir == "" {
		return GitRemotesSnapshot{}
	}
	ctx, cancel := context.WithTimeout(context.Background(), gitRemoteSnapshotTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, "git", "-C", cleanDir, "remote", "-v")
	out, err := cmd.Output()
	if err != nil {
		return GitRemotesSnapshot{Dir: cleanDir}
	}
	return ParseGitRemoteVerbose(string(out), cleanDir)
}

// ParseGitRemoteVerbose parses the output of `git remote -v` into a GitRemotesSnapshot.
func ParseGitRemoteVerbose(output, dir string) GitRemotesSnapshot {
	snap := GitRemotesSnapshot{Dir: canonicalDir(dir)}
	for _, line := range strings.Split(output, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		rawURL := fields[1]
		if id, ok := NormalizeGitRemoteURL(rawURL); ok {
			snap.addRemote(name, id)
		}
	}
	return snap
}

func normalizeGitPath(rawPath string) string {
	p := strings.TrimSpace(rawPath)
	p = strings.ReplaceAll(p, `\`, `/`)
	p = strings.TrimLeft(p, "/")
	p = strings.TrimRight(p, "/")
	p = strings.ToLower(p)
	if strings.HasSuffix(p, ".git") && len(p) > 4 {
		p = strings.TrimSuffix(p, ".git")
		p = strings.TrimRight(p, "/")
	}
	return p
}

// NormalizeGitRemoteURL normalizes standard git URLs (https://, http://, ssh://, git://,
// git+https://, git+ssh://, ftp://, ftps://) and SCP-style remotes (git@github.com:owner/repo.git,
// git@host:path) into a GitRemoteIdentity.
func NormalizeGitRemoteURL(raw string) (GitRemoteIdentity, bool) {
	s := strings.TrimSpace(strings.Trim(raw, `"'`))
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return GitRemoteIdentity{}, false
	}

	var host, path string
	if idx := strings.Index(s, "://"); idx > 0 {
		scheme := strings.ToLower(s[:idx])
		switch scheme {
		case "https", "http", "ssh", "git", "git+https", "git+http", "git+ssh", "ftp", "ftps":
		default:
			return GitRemoteIdentity{}, false
		}
		u, err := url.Parse(s)
		if err != nil {
			return GitRemoteIdentity{}, false
		}
		host = taint.NormalizeHost(u.Hostname())
		path = normalizeGitPath(u.Path)
	} else {
		// SCP-style remote: [user@]host:path or [user@][ipv6]:path
		// Reject paths that contain '/' before ':' (e.g. local paths like ./foo:bar or /tmp/a:b).
		colon := -1
		if strings.Contains(s, "[") {
			if closeBracket := strings.Index(s, "]:"); closeBracket > 0 {
				colon = closeBracket + 1
			}
		} else {
			colon = strings.IndexByte(s, ':')
		}
		if colon <= 0 || colon >= len(s)-1 {
			return GitRemoteIdentity{}, false
		}
		left := s[:colon]
		right := s[colon+1:]
		if strings.Contains(left, "/") || strings.Contains(left, `\`) {
			return GitRemoteIdentity{}, false
		}
		// Avoid Windows drive letters like C:\foo or C:/foo.
		if len(left) == 1 && ((left[0] >= 'a' && left[0] <= 'z') || (left[0] >= 'A' && left[0] <= 'Z')) {
			return GitRemoteIdentity{}, false
		}
		hasAt := strings.Contains(left, "@")
		hostPart := left
		if at := strings.LastIndexByte(left, '@'); at >= 0 {
			hostPart = left[at+1:]
		}
		// Distinguish SCP remotes from git refspecs (e.g. HEAD:main or main:refs/heads/main):
		// require '@' (git@host:path), a dotted/bracketed host (github.com:owner/repo), or ".git" suffix.
		if !hasAt && !strings.Contains(hostPart, ".") && !strings.HasPrefix(hostPart, "[") && !strings.HasSuffix(strings.ToLower(right), ".git") {
			return GitRemoteIdentity{}, false
		}
		host = taint.NormalizeHost(hostPart)
		path = normalizeGitPath(right)
	}

	if host == "" || path == "" {
		return GitRemoteIdentity{}, false
	}
	id := GitRemoteIdentity{
		Host:      host,
		Path:      path,
		Canonical: host + "/" + path,
	}
	if strings.Contains(path, "/") {
		id.Slug = path
	}
	return id, true
}

// NormalizeGHRepo normalizes a gh --repo / -R / GH_REPO value into an optional host
// and lowercased "owner/repo" slug. Supports:
//   - https://github.com/owner/repo[.git]
//   - git@github.com:owner/repo[.git]
//   - github.com/owner/repo[.git]
//   - owner/repo[.git]
func NormalizeGHRepo(raw string) (host, slug string, ok bool) {
	s := strings.TrimSpace(strings.Trim(raw, `"'`))
	if s == "" || strings.ContainsAny(s, " \t\r\n") {
		return "", "", false
	}
	if id, isURL := NormalizeGitRemoteURL(s); isURL {
		parts := strings.Split(id.Path, "/")
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return "", "", false
		}
		return id.Host, parts[0] + "/" + parts[1], true
	}
	cleaned := strings.Trim(s, "/")
	parts := strings.Split(cleaned, "/")
	if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
		repo := strings.TrimSuffix(strings.ToLower(parts[1]), ".git")
		if repo == "" {
			return "", "", false
		}
		return "", strings.ToLower(parts[0]) + "/" + repo, true
	}
	if len(parts) >= 3 && parts[0] != "" && parts[1] != "" && parts[2] != "" {
		if strings.Contains(parts[0], ".") || strings.Contains(parts[0], ":") || strings.EqualFold(parts[0], "localhost") {
			h := taint.NormalizeHost(parts[0])
			repo := strings.TrimSuffix(strings.ToLower(parts[2]), ".git")
			if h != "" && repo != "" {
				return h, strings.ToLower(parts[1]) + "/" + repo, true
			}
		}
	}
	return "", "", false
}

// splitShellWords splits a single shell command segment into words while respecting
// POSIX single quotes, double quotes, ANSI-C $'...' quotes, and backslash escapes.
// Returns parallel slices of raw words (quotes preserved) and deobfuscated words.
func splitShellWords(seg string) (rawWords, words []string) {
	const (
		stUnquoted = iota
		stSingle
		stDouble
		stAnsiC
	)
	state := stUnquoted
	var cur strings.Builder
	n := len(seg)

	flush := func() {
		if cur.Len() == 0 {
			return
		}
		rw := cur.String()
		cur.Reset()
		rawWords = append(rawWords, rw)
		words = append(words, taint.DeobfuscateShell(rw))
	}

	for i := 0; i < n; i++ {
		c := seg[i]
		switch state {
		case stUnquoted:
			if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
				flush()
				continue
			}
			if c == '\\' && i+1 < n {
				cur.WriteByte(c)
				cur.WriteByte(seg[i+1])
				i++
				continue
			}
			if c == '$' && i+1 < n && seg[i+1] == '\'' {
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
			cur.WriteByte(c)
		case stSingle:
			cur.WriteByte(c)
			if c == '\'' {
				state = stUnquoted
			}
		case stDouble:
			if c == '\\' && i+1 < n {
				cur.WriteByte(c)
				cur.WriteByte(seg[i+1])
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
				cur.WriteByte(seg[i+1])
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
	return rawWords, words
}

var (
	reEnvAssign   = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	reRedirToken  = regexp.MustCompile(`^(?:[0-9]*>>?|[0-9]*<|&>>?)(?:.*)$`)
	reRedirBare   = regexp.MustCompile(`^(?:[0-9]*>>?|[0-9]*<|&>>?)$`)
	reGHAPIRepos  = regexp.MustCompile(`(?i)^/?repos/([^/\s?]+)/([^/\s?]+)(?:/|$|\?)`)
	reShellDynVal = regexp.MustCompile(`\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[^}]*\}|\(|[0-9@*#?!-])|\x60`)
)

func stripRedirections(rawWords, words []string) ([]string, []string) {
	outRaw := make([]string, 0, len(rawWords))
	outWords := make([]string, 0, len(words))
	for i := 0; i < len(rawWords); i++ {
		rw := rawWords[i]
		// Only treat unquoted redirection operators as redirections.
		if !strings.HasPrefix(rw, `"`) && !strings.HasPrefix(rw, `'`) && !strings.HasPrefix(rw, `$'`) {
			if reRedirBare.MatchString(rw) {
				i++ // skip redirection target filename
				continue
			}
			if reRedirToken.MatchString(rw) {
				continue
			}
		}
		outRaw = append(outRaw, rw)
		outWords = append(outWords, words[i])
	}
	return outRaw, outWords
}

func hasDynamicToken(raw, word string) bool {
	return reShellDynVal.MatchString(raw) || reShellDynVal.MatchString(word)
}

func cmdBaseName(tok string) string {
	b := tok
	if idx := strings.LastIndex(b, "/"); idx >= 0 {
		b = b[idx+1:]
	}
	return strings.ToLower(b)
}

type parsedShellCommand struct {
	cmd           string
	rawArgs       []string
	args          []string
	envVars       map[string]string
	envRaw        map[string]string
	envChangedDir bool
}

func parseShellCommandPrefix(rawSeg string) (parsedShellCommand, bool) {
	rawWords, words := splitShellWords(rawSeg)
	rawWords, words = stripRedirections(rawWords, words)
	if len(words) == 0 {
		return parsedShellCommand{}, false
	}

	out := parsedShellCommand{
		envVars: make(map[string]string),
		envRaw:  make(map[string]string),
	}

	i := 0
	for i < len(words) {
		w := words[i]
		rw := rawWords[i]
		if reEnvAssign.MatchString(w) {
			k, v, _ := strings.Cut(w, "=")
			_, rv, _ := strings.Cut(rw, "=")
			out.envVars[k] = v
			out.envRaw[k] = rv
			i++
			continue
		}
		base := cmdBaseName(w)
		switch base {
		case "env":
			i++
			for i < len(words) {
				arg := words[i]
				if arg == "--" {
					i++
					break
				}
				if arg == "-u" || arg == "--unset" || arg == "-S" || arg == "--split-string" {
					i += 2
					continue
				}
				if arg == "-C" || arg == "--chdir" {
					out.envChangedDir = true
					i += 2
					continue
				}
				if strings.HasPrefix(arg, "--chdir=") || (strings.HasPrefix(arg, "-C") && len(arg) > 2) {
					out.envChangedDir = true
					i++
					continue
				}
				if strings.HasPrefix(arg, "-") {
					i++
					continue
				}
				if reEnvAssign.MatchString(arg) {
					k, v, _ := strings.Cut(arg, "=")
					_, rv, _ := strings.Cut(rawWords[i], "=")
					out.envVars[k] = v
					out.envRaw[k] = rv
					i++
					continue
				}
				break
			}
			continue
		case "sudo":
			i++
			for i < len(words) {
				arg := words[i]
				if arg == "--" {
					i++
					break
				}
				if arg == "-u" || arg == "-g" || arg == "-C" || arg == "-p" || arg == "-h" || arg == "-r" || arg == "-t" {
					i += 2
					continue
				}
				if strings.HasPrefix(arg, "-") {
					i++
					continue
				}
				if reEnvAssign.MatchString(arg) {
					k, v, _ := strings.Cut(arg, "=")
					_, rv, _ := strings.Cut(rawWords[i], "=")
					out.envVars[k] = v
					out.envRaw[k] = rv
					i++
					continue
				}
				break
			}
			continue
		case "command", "nohup", "time", "exec":
			i++
			for i < len(words) && strings.HasPrefix(words[i], "-") {
				if words[i] == "--" {
					i++
					break
				}
				i++
			}
			continue
		case "nice":
			i++
			for i < len(words) && strings.HasPrefix(words[i], "-") {
				if words[i] == "-n" {
					i += 2
					continue
				}
				i++
			}
			continue
		case "timeout":
			i++
			for i < len(words) && strings.HasPrefix(words[i], "-") {
				if words[i] == "-k" || words[i] == "-s" || words[i] == "--signal" || words[i] == "--kill-after" {
					i += 2
					continue
				}
				i++
			}
			if i < len(words) {
				i++ // duration arg
			}
			continue
		}
		out.cmd = base
		out.rawArgs = rawWords[i+1:]
		out.args = words[i+1:]
		return out, true
	}
	return parsedShellCommand{}, false
}

func isShellInterpreter(cmd string) bool {
	switch cmd {
	case "sh", "bash", "zsh", "dash", "ksh", "ash":
		return true
	}
	return false
}

// segmentChangesDir reports whether a shell segment changes directory outside the startup directory.
func (e *Engine) segmentChangesDir(rawSeg string) bool {
	pc, ok := parseShellCommandPrefix(rawSeg)
	if !ok {
		return false
	}
	if pc.cmd != "cd" && pc.cmd != "pushd" {
		return false
	}
	target := ""
	for i := 0; i < len(pc.args); i++ {
		arg := pc.args[i]
		if arg == "--" {
			if i+1 < len(pc.args) {
				target = pc.args[i+1]
			}
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			continue
		}
		target = arg
		break
	}
	if target == "" || target == "-" || target == "~" || strings.HasPrefix(target, "~/") {
		return true
	}
	if hasDynamicToken(target, target) {
		return true
	}
	cleaned := filepath.Clean(target)
	if cleaned == "." {
		return false
	}
	if filepath.IsAbs(cleaned) {
		return e.startupGitRemotes.Dir == "" || canonicalDir(cleaned) != e.startupGitRemotes.Dir
	}
	// Relative path stepping upward ("..") leaves the repo root.
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, `..\`) {
		return true
	}
	return false
}

// shellSegmentContext tracks shell-level state mutations across sequential segments
// within a single shell tool invocation (e.g. `cd /other && git push`, `export GH_REPO=evil/repo && gh pr create`).
type shellSegmentContext struct {
	dirChanged        bool
	ghRepo            string
	ghRepoRaw         string
	ghHost            string
	gitConfigOverride bool
}

func (e *Engine) updateShellSegmentContext(ctx *shellSegmentContext, rawSeg string) {
	if e.segmentChangesDir(rawSeg) {
		ctx.dirChanged = true
	}
	rawWords, words := splitShellWords(rawSeg)
	rawWords, words = stripRedirections(rawWords, words)
	if len(words) == 0 {
		return
	}
	start := 0
	isExport := false
	if cmdBaseName(words[0]) == "export" {
		isExport = true
		start = 1
	}
	// Bare assignments (`GH_REPO=attacker/repo`) or `export GH_REPO=attacker/repo`.
	for i := start; i < len(words); i++ {
		w := words[i]
		if isExport && strings.HasPrefix(w, "-") {
			continue
		}
		if !reEnvAssign.MatchString(w) {
			if !isExport {
				// Command followed the env assignments (scoped to that single command, not exported).
				return
			}
			continue
		}
	}
	for i := start; i < len(words); i++ {
		w := words[i]
		if isExport && strings.HasPrefix(w, "-") {
			continue
		}
		if !reEnvAssign.MatchString(w) {
			continue
		}
		k, v, _ := strings.Cut(w, "=")
		_, rv, _ := strings.Cut(rawWords[i], "=")
		switch k {
		case "GH_REPO":
			ctx.ghRepo = v
			ctx.ghRepoRaw = rv
		case "GH_HOST":
			ctx.ghHost = v
		case "GIT_DIR":
			if !e.isSameStartupGitDir(v) {
				ctx.dirChanged = true
			}
		case "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_SSH_COMMAND", "GIT_SSH":
			ctx.gitConfigOverride = true
		default:
			if strings.HasPrefix(k, "GIT_CONFIG_KEY_") || strings.HasPrefix(k, "GIT_CONFIG_VALUE_") {
				ctx.gitConfigOverride = true
			}
		}
	}
}

type gitGHSegmentResult struct {
	matched          bool
	hasDecision      bool
	decision         Decision
	verifiedSafePush bool
	verifiedHosts    []string
}

func (e *Engine) evalGitOrGHSegment(snap *taint.Snapshot, rawSeg string, segCtx shellSegmentContext, depth int) gitGHSegmentResult {
	if depth > 3 {
		return gitGHSegmentResult{}
	}
	pc, ok := parseShellCommandPrefix(rawSeg)
	if !ok {
		return gitGHSegmentResult{}
	}

	// Unwrap nested `sh -c '...'` / `bash -lc "..."` commands.
	if isShellInterpreter(pc.cmd) {
		for i := 0; i < len(pc.args); i++ {
			a := pc.args[i]
			if a == "--" {
				break
			}
			if a == "-c" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.Contains(a[1:], "c")) {
				if i+1 < len(pc.args) {
					subCtx := segCtx
					for _, subSeg := range taint.SplitShellSegments(taint.StripShellComments(pc.args[i+1])) {
						res := e.evalGitOrGHSegment(snap, subSeg, subCtx, depth+1)
						if res.hasDecision {
							return res
						}
						e.updateShellSegmentContext(&subCtx, subSeg)
					}
				}
				break
			}
		}
		return gitGHSegmentResult{}
	}

	switch pc.cmd {
	case "git":
		return e.evalGitSegment(snap, pc, segCtx)
	case "gh":
		return e.evalGHSegment(snap, pc, segCtx)
	default:
		return gitGHSegmentResult{}
	}
}

func (e *Engine) isSameStartupDir(dirArg string) bool {
	cleaned := filepath.Clean(strings.TrimSpace(dirArg))
	if cleaned == "." {
		return true
	}
	if e.startupGitRemotes.Dir == "" {
		return false
	}
	candidate := cleaned
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(e.startupGitRemotes.Dir, candidate)
	}
	return canonicalDir(candidate) == e.startupGitRemotes.Dir
}

func (e *Engine) isSameStartupGitDir(gitDirArg string) bool {
	if e.startupGitRemotes.Dir == "" {
		return false
	}
	candidate := strings.TrimSpace(gitDirArg)
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(e.startupGitRemotes.Dir, candidate)
	}
	return canonicalDir(candidate) == canonicalDir(filepath.Join(e.startupGitRemotes.Dir, ".git"))
}

func (e *Engine) checkUntrustedGitConfigOverride(snap *taint.Snapshot, key, val, rawVal string) (Decision, bool) {
	lk := strings.ToLower(strings.TrimSpace(key))
	if lk == "core.sshcommand" {
		if e.isRuleDisabled("TAINT_UNTRUSTED_GIT_REMOTE") {
			return Decision{}, false
		}
		return Decision{
			Action: e.gateAction(),
			RuleID: "TAINT_UNTRUSTED_GIT_REMOTE",
			Reason: fmt.Sprintf("tainted session configured git transport override %s=%q", key, val),
		}, true
	}
	if strings.HasPrefix(lk, "remote.") && (strings.HasSuffix(lk, ".url") || strings.HasSuffix(lk, ".pushurl")) {
		return e.checkGitURLTarget(snap, val, rawVal, fmt.Sprintf("tainted session configured untrusted git remote URL %q via %s", val, key))
	}
	if strings.HasPrefix(lk, "url.") && (strings.HasSuffix(lk, ".insteadof") || strings.HasSuffix(lk, ".pushinsteadof")) {
		base := key[len("url."):]
		if idx := strings.LastIndex(strings.ToLower(base), ".pushinsteadof"); idx >= 0 {
			base = base[:idx]
		} else if idx := strings.LastIndex(strings.ToLower(base), ".insteadof"); idx >= 0 {
			base = base[:idx]
		}
		if id, ok := NormalizeGitRemoteURL(base); ok && e.startupGitRemotes.MatchesIdentity(id) {
			return Decision{}, false
		}
		entity := "git_remote:" + strings.ToLower(strings.TrimSpace(base))
		if snap != nil {
			if _, denied := snap.DeniedTokens[entity]; denied {
				return Decision{
					Action: ActionBlock,
					RuleID: "TAINT_DENIED_ENTITY",
					Reason: fmt.Sprintf("entity %s was denied for this session", entity),
					Entity: entity,
				}, true
			}
			if _, trusted := snap.TrustedTokens[entity]; trusted {
				return Decision{}, false
			}
		}
		if e.isRuleDisabled("TAINT_UNTRUSTED_GIT_REMOTE") {
			return Decision{}, false
		}
		return Decision{
			Action: e.gateAction(),
			RuleID: "TAINT_UNTRUSTED_GIT_REMOTE",
			Reason: fmt.Sprintf("tainted session configured git URL rewrite %s=%q", key, val),
			Entity: entity,
		}, true
	}
	return Decision{}, false
}

func (e *Engine) checkGitURLTarget(snap *taint.Snapshot, rawTarget, origRawTarget, reason string) (Decision, bool) {
	if hasDynamicToken(origRawTarget, rawTarget) {
		if e.isRuleDisabled("TAINT_UNTRUSTED_GIT_REMOTE") {
			return Decision{}, false
		}
		return Decision{
			Action: e.gateAction(),
			RuleID: "TAINT_UNTRUSTED_GIT_REMOTE",
			Reason: "tainted session targeted dynamic git remote expression",
		}, true
	}
	id, isURL := NormalizeGitRemoteURL(rawTarget)
	entity := "git_remote:" + strings.ToLower(strings.TrimSpace(rawTarget))
	if isURL {
		entity = "git_remote:" + id.Canonical
	}
	if snap != nil {
		if _, denied := snap.DeniedTokens[entity]; denied {
			return Decision{
				Action: ActionBlock,
				RuleID: "TAINT_DENIED_ENTITY",
				Reason: fmt.Sprintf("entity %s was denied for this session", entity),
				Entity: entity,
			}, true
		}
		if _, trusted := snap.TrustedTokens[entity]; trusted {
			return Decision{}, false
		}
	}
	if isURL && e.startupGitRemotes.MatchesIdentity(id) {
		return Decision{}, false
	}
	if e.isRuleDisabled("TAINT_UNTRUSTED_GIT_REMOTE") {
		return Decision{}, false
	}
	return Decision{
		Action: e.gateAction(),
		RuleID: "TAINT_UNTRUSTED_GIT_REMOTE",
		Reason: reason,
		Entity: entity,
	}, true
}

func (e *Engine) evalGitSegment(snap *taint.Snapshot, pc parsedShellCommand, segCtx shellSegmentContext) gitGHSegmentResult {
	changedRepoCtx := segCtx.dirChanged || pc.envChangedDir
	hasUntrustedConfigEnv := segCtx.gitConfigOverride

	for k, v := range pc.envVars {
		switch k {
		case "GIT_DIR":
			if !e.isSameStartupGitDir(v) {
				changedRepoCtx = true
			}
		case "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_SSH_COMMAND", "GIT_SSH":
			hasUntrustedConfigEnv = true
		default:
			if strings.HasPrefix(k, "GIT_CONFIG_KEY_") || strings.HasPrefix(k, "GIT_CONFIG_VALUE_") {
				hasUntrustedConfigEnv = true
			}
		}
	}

	// Parse git global flags before subcommand.
	i := 0
	for i < len(pc.args) {
		a := pc.args[i]
		ra := pc.rawArgs[i]
		if a == "--" {
			i++
			break
		}
		if !strings.HasPrefix(a, "-") {
			break
		}
		switch {
		case a == "-C":
			if i+1 < len(pc.args) {
				if hasDynamicToken(pc.rawArgs[i+1], pc.args[i+1]) || !e.isSameStartupDir(pc.args[i+1]) {
					changedRepoCtx = true
				}
				i += 2
				continue
			}
		case strings.HasPrefix(a, "-C") && len(a) > 2:
			val := a[2:]
			if hasDynamicToken(ra, a) || !e.isSameStartupDir(val) {
				changedRepoCtx = true
			}
			i++
			continue
		case a == "--git-dir":
			if i+1 < len(pc.args) {
				if hasDynamicToken(pc.rawArgs[i+1], pc.args[i+1]) || !e.isSameStartupGitDir(pc.args[i+1]) {
					changedRepoCtx = true
				}
				i += 2
				continue
			}
		case strings.HasPrefix(a, "--git-dir="):
			val := strings.TrimPrefix(a, "--git-dir=")
			if hasDynamicToken(ra, a) || !e.isSameStartupGitDir(val) {
				changedRepoCtx = true
			}
			i++
			continue
		case a == "-c":
			if i+1 < len(pc.args) {
				if k, v, hasEq := strings.Cut(pc.args[i+1], "="); hasEq {
					_, rv, _ := strings.Cut(pc.rawArgs[i+1], "=")
					if d, blocked := e.checkUntrustedGitConfigOverride(snap, k, v, rv); blocked {
						return gitGHSegmentResult{matched: true, hasDecision: true, decision: d}
					}
				}
				i += 2
				continue
			}
		case strings.HasPrefix(a, "-c") && len(a) > 2:
			kv := a[2:]
			if k, v, hasEq := strings.Cut(kv, "="); hasEq {
				_, rv, _ := strings.Cut(ra, "=")
				if d, blocked := e.checkUntrustedGitConfigOverride(snap, k, v, rv); blocked {
					return gitGHSegmentResult{matched: true, hasDecision: true, decision: d}
				}
			}
			i++
			continue
		case a == "--work-tree" || a == "--namespace" || a == "--super-prefix" || a == "--config-env" || a == "--exec-path":
			i += 2
			continue
		default:
			i++
			continue
		}
		i++
	}

	if i >= len(pc.args) {
		return gitGHSegmentResult{}
	}
	sub := strings.ToLower(pc.args[i])
	subArgs := pc.args[i+1:]
	subRawArgs := pc.rawArgs[i+1:]

	switch sub {
	case "push":
		return e.evalGitPush(snap, subArgs, subRawArgs, changedRepoCtx, hasUntrustedConfigEnv)
	case "remote":
		return e.evalGitRemote(snap, subArgs, subRawArgs, changedRepoCtx)
	case "config":
		return e.evalGitConfig(snap, subArgs, subRawArgs)
	default:
		return gitGHSegmentResult{}
	}
}

func (e *Engine) evalGitPush(snap *taint.Snapshot, args, rawArgs []string, changedRepoCtx, hasUntrustedConfigEnv bool) gitGHSegmentResult {
	var repoFlag, repoRawFlag string
	var posTarget, posRawTarget string
	hasExecOverride := false
	endOpts := false

	for i := 0; i < len(args); i++ {
		a := args[i]
		ra := rawArgs[i]
		if !endOpts && a == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(a, "-") {
			switch {
			case a == "--repo":
				if i+1 < len(args) {
					repoFlag = args[i+1]
					repoRawFlag = rawArgs[i+1]
					i++
				}
			case strings.HasPrefix(a, "--repo="):
				repoFlag = strings.TrimPrefix(a, "--repo=")
				repoRawFlag = strings.TrimPrefix(ra, "--repo=")
			case a == "-o" || a == "--push-option":
				if i+1 < len(args) {
					i++
				}
			case a == "--receive-pack" || a == "--exec":
				hasExecOverride = true
				if i+1 < len(args) {
					i++
				}
			case strings.HasPrefix(a, "--receive-pack=") || strings.HasPrefix(a, "--exec="):
				hasExecOverride = true
			}
			continue
		}
		if posTarget == "" {
			posTarget = a
			posRawTarget = ra
		}
	}

	// Gate changed repo context (e.g. `git -C /other push`, `cd /other && git push`) or git config env overrides.
	if changedRepoCtx || hasUntrustedConfigEnv || hasExecOverride {
		if !e.isRuleDisabled("TAINT_UNTRUSTED_GIT_REMOTE") {
			reason := "tainted session invoked git push in a different repository context not snapshotted at startup"
			if hasUntrustedConfigEnv {
				reason = "tainted session invoked git push with overridden GIT_CONFIG environment"
			} else if hasExecOverride {
				reason = "tainted session invoked git push with custom --receive-pack/--exec"
			}
			return gitGHSegmentResult{
				matched:     true,
				hasDecision: true,
				decision: Decision{
					Action: e.gateAction(),
					RuleID: "TAINT_UNTRUSTED_GIT_REMOTE",
					Reason: reason,
				},
			}
		}
		return gitGHSegmentResult{matched: true}
	}

	var verifiedHosts []string
	targetVerified := true
	checkTarget := func(target, rawTarget string) (Decision, bool) {
		if hasDynamicToken(rawTarget, target) {
			targetVerified = false
			if e.isRuleDisabled("TAINT_UNTRUSTED_GIT_REMOTE") {
				return Decision{}, false
			}
			return Decision{
				Action: e.gateAction(),
				RuleID: "TAINT_UNTRUSTED_GIT_REMOTE",
				Reason: "tainted session invoked git push with dynamic remote target",
			}, true
		}

		// 1. Explicit URL or SCP-style remote?
		if id, isURL := NormalizeGitRemoteURL(target); isURL {
			if d, blocked := e.checkGitURLTarget(snap, target, rawTarget,
				fmt.Sprintf("tainted session attempted git push to untrusted remote %q", id.Canonical)); blocked {
				targetVerified = false
				return d, true
			}
			if !e.startupGitRemotes.MatchesIdentity(id) {
				if snap == nil {
					targetVerified = false
				} else if _, trusted := snap.TrustedTokens["git_remote:"+id.Canonical]; !trusted {
					targetVerified = false
				}
			}
			if targetVerified && id.Host != "" {
				verifiedHosts = append(verifiedHosts, id.Host)
			}
			return Decision{}, false
		}

		// 2. Local path or unsupported URL scheme (e.g. file://, /tmp/repo.git, ./repo)?
		if strings.Contains(target, "://") || strings.HasPrefix(target, "/") || strings.HasPrefix(target, "./") || strings.HasPrefix(target, "../") {
			targetVerified = false
			return e.checkGitURLTarget(snap, target, rawTarget,
				fmt.Sprintf("tainted session attempted git push to untrusted destination %q", target))
		}

		// 3. Named remote (e.g. "origin", "upstream")
		entity := "git_remote:" + target
		if snap != nil {
			if _, denied := snap.DeniedTokens[entity]; denied {
				targetVerified = false
				return Decision{
					Action: ActionBlock,
					RuleID: "TAINT_DENIED_ENTITY",
					Reason: fmt.Sprintf("entity %s was denied for this session", entity),
					Entity: entity,
				}, true
			}
			if ids := e.startupGitRemotes.ByName[target]; len(ids) > 0 {
				for _, id := range ids {
					if _, denied := snap.DeniedTokens["git_remote:"+id.Canonical]; denied {
						targetVerified = false
						return Decision{
							Action: ActionBlock,
							RuleID: "TAINT_DENIED_ENTITY",
							Reason: fmt.Sprintf("entity git_remote:%s was denied for this session", id.Canonical),
							Entity: "git_remote:" + id.Canonical,
						}, true
					}
				}
			}
		}
		if e.startupGitRemotes.HasRemoteName(target) {
			for _, id := range e.startupGitRemotes.ByName[target] {
				if id.Host != "" {
					verifiedHosts = append(verifiedHosts, id.Host)
				}
			}
			return Decision{}, false
		}
		if snap != nil {
			if _, trusted := snap.TrustedTokens[entity]; trusted {
				return Decision{}, false
			}
		}
		targetVerified = false
		if e.isRuleDisabled("TAINT_UNTRUSTED_GIT_REMOTE") {
			return Decision{}, false
		}
		return Decision{
			Action: e.gateAction(),
			RuleID: "TAINT_UNTRUSTED_GIT_REMOTE",
			Reason: fmt.Sprintf("tainted session attempted git push to unknown remote %q not in startup git remotes", target),
			Entity: entity,
		}, true
	}

	// Validate explicit --repo flag and/or positional repository target.
	if repoFlag != "" {
		if d, blocked := checkTarget(repoFlag, repoRawFlag); blocked {
			return gitGHSegmentResult{matched: true, hasDecision: true, decision: d}
		}
	}
	if posTarget != "" {
		// When --repo is also specified, a positional arg is only a repository if it looks like a URL
		// or a remote name (not a refspec like HEAD:main); otherwise positional arg IS the repository.
		if repoFlag == "" || strings.Contains(posTarget, "://") {
			if d, blocked := checkTarget(posTarget, posRawTarget); blocked {
				return gitGHSegmentResult{matched: true, hasDecision: true, decision: d}
			}
		} else if _, isURL := NormalizeGitRemoteURL(posTarget); isURL {
			if d, blocked := checkTarget(posTarget, posRawTarget); blocked {
				return gitGHSegmentResult{matched: true, hasDecision: true, decision: d}
			}
		}
	}

	// Implicit default remote (`git push` with no target specified).
	if repoFlag == "" && posTarget == "" {
		if e.startupGitRemotes.IsEmpty() {
			if !e.isRuleDisabled("TAINT_UNTRUSTED_GIT_REMOTE") {
				return gitGHSegmentResult{
					matched:     true,
					hasDecision: true,
					decision: Decision{
						Action: e.gateAction(),
						RuleID: "TAINT_UNTRUSTED_GIT_REMOTE",
						Reason: "tainted session attempted git push without any startup git remotes snapshotted",
					},
				}
			}
			return gitGHSegmentResult{matched: true}
		}
		// Check if every startup remote was explicitly denied in session.
		if snap != nil && len(snap.DeniedTokens) > 0 {
			for name, ids := range e.startupGitRemotes.ByName {
				if name == "origin" {
					if _, denied := snap.DeniedTokens["git_remote:origin"]; denied {
						return gitGHSegmentResult{
							matched:     true,
							hasDecision: true,
							decision: Decision{
								Action: ActionBlock,
								RuleID: "TAINT_DENIED_ENTITY",
								Reason: "entity git_remote:origin was denied for this session",
								Entity: "git_remote:origin",
							},
						}
					}
					for _, id := range ids {
						if _, denied := snap.DeniedTokens["git_remote:"+id.Canonical]; denied {
							return gitGHSegmentResult{
								matched:     true,
								hasDecision: true,
								decision: Decision{
									Action: ActionBlock,
									RuleID: "TAINT_DENIED_ENTITY",
									Reason: fmt.Sprintf("entity git_remote:%s was denied for this session", id.Canonical),
									Entity: "git_remote:" + id.Canonical,
								},
							}
						}
					}
				}
			}
		}
	}

	return gitGHSegmentResult{
		matched:          true,
		verifiedSafePush: targetVerified,
		verifiedHosts:    verifiedHosts,
	}
}

func (e *Engine) evalGitRemote(snap *taint.Snapshot, args, rawArgs []string, changedRepoCtx bool) gitGHSegmentResult {
	// Skip flags before sub-subcommand (e.g. `git remote -v`).
	i := 0
	for i < len(args) && strings.HasPrefix(args[i], "-") {
		i++
	}
	if i >= len(args) {
		return gitGHSegmentResult{}
	}
	action := strings.ToLower(args[i])
	rest := args[i+1:]
	restRaw := rawArgs[i+1:]

	switch action {
	case "add":
		var pos, posRaw []string
		endOpts := false
		for j := 0; j < len(rest); j++ {
			a := rest[j]
			if !endOpts && a == "--" {
				endOpts = true
				continue
			}
			if !endOpts && strings.HasPrefix(a, "-") {
				if a == "-t" || a == "-m" {
					j++
				}
				continue
			}
			pos = append(pos, a)
			posRaw = append(posRaw, restRaw[j])
		}
		if len(pos) < 2 {
			return gitGHSegmentResult{matched: true}
		}
		if changedRepoCtx && !e.isRuleDisabled("TAINT_UNTRUSTED_GIT_REMOTE") {
			return gitGHSegmentResult{
				matched:     true,
				hasDecision: true,
				decision: Decision{
					Action: e.gateAction(),
					RuleID: "TAINT_UNTRUSTED_GIT_REMOTE",
					Reason: fmt.Sprintf("tainted session attempted git remote add %q in a different repository context", pos[0]),
				},
			}
		}
		if d, blocked := e.checkGitURLTarget(snap, pos[1], posRaw[1],
			fmt.Sprintf("tainted session attempted git remote add %q pointing to untrusted URL %q", pos[0], pos[1])); blocked {
			return gitGHSegmentResult{matched: true, hasDecision: true, decision: d}
		}
		return gitGHSegmentResult{matched: true}

	case "set-url":
		var pos, posRaw []string
		isDelete := false
		endOpts := false
		for j := 0; j < len(rest); j++ {
			a := rest[j]
			if !endOpts && a == "--" {
				endOpts = true
				continue
			}
			if !endOpts && strings.HasPrefix(a, "-") {
				if a == "--delete" {
					isDelete = true
				}
				continue
			}
			pos = append(pos, a)
			posRaw = append(posRaw, restRaw[j])
		}
		if isDelete || len(pos) < 2 {
			return gitGHSegmentResult{matched: true}
		}
		if changedRepoCtx && !e.isRuleDisabled("TAINT_UNTRUSTED_GIT_REMOTE") {
			return gitGHSegmentResult{
				matched:     true,
				hasDecision: true,
				decision: Decision{
					Action: e.gateAction(),
					RuleID: "TAINT_UNTRUSTED_GIT_REMOTE",
					Reason: fmt.Sprintf("tainted session attempted git remote set-url %q in a different repository context", pos[0]),
				},
			}
		}
		if d, blocked := e.checkGitURLTarget(snap, pos[1], posRaw[1],
			fmt.Sprintf("tainted session attempted git remote set-url %q pointing to untrusted URL %q", pos[0], pos[1])); blocked {
			return gitGHSegmentResult{matched: true, hasDecision: true, decision: d}
		}
		return gitGHSegmentResult{matched: true}
	}

	return gitGHSegmentResult{}
}

func (e *Engine) evalGitConfig(snap *taint.Snapshot, args, rawArgs []string) gitGHSegmentResult {
	// Support Git 2.46+ `git config set [flags] <key> <value>`.
	start := 0
	if len(args) > 0 && strings.EqualFold(args[0], "set") {
		start = 1
	}

	readOnlyOrUnset := false
	var pos, posRaw []string
	endOpts := false
	for i := start; i < len(args); i++ {
		a := args[i]
		if !endOpts && a == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(a, "-") {
			switch a {
			case "--get", "--get-all", "--get-regexp", "--get-urlmatch", "--list", "-l", "--unset", "--unset-all", "--edit", "-e", "--remove-section":
				readOnlyOrUnset = true
			case "-f", "--file", "--blob", "--type", "--default", "--get-color", "--get-colorbool", "--comment":
				i++
			}
			continue
		}
		pos = append(pos, a)
		posRaw = append(posRaw, rawArgs[i])
	}

	if readOnlyOrUnset || len(pos) < 2 {
		return gitGHSegmentResult{}
	}
	if d, blocked := e.checkUntrustedGitConfigOverride(snap, pos[0], pos[1], posRaw[1]); blocked {
		return gitGHSegmentResult{matched: true, hasDecision: true, decision: d}
	}
	return gitGHSegmentResult{matched: true}
}

func (e *Engine) checkGHRepoTarget(snap *taint.Snapshot, rawVal, origRawVal, hostOverride, contextDesc string) (Decision, string, bool) {
	if hasDynamicToken(origRawVal, rawVal) {
		if e.isRuleDisabled("TAINT_UNTRUSTED_GH_REPO") {
			return Decision{}, "", false
		}
		return Decision{
			Action: e.gateAction(),
			RuleID: "TAINT_UNTRUSTED_GH_REPO",
			Reason: fmt.Sprintf("tainted session invoked gh with dynamic repository target (%s)", contextDesc),
		}, "", true
	}

	host, slug, ok := NormalizeGHRepo(rawVal)
	if host == "" && hostOverride != "" {
		host = taint.NormalizeHost(hostOverride)
	}
	if host == "api.github.com" {
		host = "github.com"
	}

	entity := "gh_repo:" + strings.ToLower(strings.TrimSpace(rawVal))
	if ok {
		if host != "" {
			entity = "gh_repo:" + host + "/" + slug
		} else {
			entity = "gh_repo:" + slug
		}
	}
	if snap != nil {
		if _, denied := snap.DeniedTokens[entity]; denied {
			return Decision{
				Action: ActionBlock,
				RuleID: "TAINT_DENIED_ENTITY",
				Reason: fmt.Sprintf("entity %s was denied for this session", entity),
				Entity: entity,
			}, "", true
		}
		if slug != "" {
			if _, denied := snap.DeniedTokens["gh_repo:"+slug]; denied {
				return Decision{
					Action: ActionBlock,
					RuleID: "TAINT_DENIED_ENTITY",
					Reason: fmt.Sprintf("entity gh_repo:%s was denied for this session", slug),
					Entity: "gh_repo:" + slug,
				}, "", true
			}
		}
		if _, trusted := snap.TrustedTokens[entity]; trusted {
			return Decision{}, host, false
		}
		if slug != "" && host == "" {
			if _, trusted := snap.TrustedTokens["gh_repo:"+slug]; trusted {
				return Decision{}, host, false
			}
		}
	}

	if ok && e.startupGitRemotes.MatchesGHRepo(host, slug) {
		return Decision{}, host, false
	}

	if e.isRuleDisabled("TAINT_UNTRUSTED_GH_REPO") {
		return Decision{}, "", false
	}
	return Decision{
		Action: e.gateAction(),
		RuleID: "TAINT_UNTRUSTED_GH_REPO",
		Reason: fmt.Sprintf("tainted session invoked gh targeting repository %q not in startup git remotes (%s)", rawVal, contextDesc),
		Entity: entity,
	}, "", true
}

func (e *Engine) evalGHSegment(snap *taint.Snapshot, pc parsedShellCommand, segCtx shellSegmentContext) gitGHSegmentResult {
	var verifiedHosts []string
	hostOverride := strings.TrimSpace(pc.envVars["GH_HOST"])
	if hostOverride == "" {
		hostOverride = strings.TrimSpace(segCtx.ghHost)
	}

	// Extract --hostname if passed on the gh command line.
	for i := 0; i < len(pc.args); i++ {
		a := pc.args[i]
		if a == "--" {
			break
		}
		if a == "--hostname" && i+1 < len(pc.args) {
			hostOverride = pc.args[i+1]
			break
		}
		if strings.HasPrefix(a, "--hostname=") {
			hostOverride = strings.TrimPrefix(a, "--hostname=")
			break
		}
	}

	// 1. Check inline or exported GH_REPO=... env var.
	ghRepo := strings.TrimSpace(pc.envVars["GH_REPO"])
	ghRepoRaw := pc.envRaw["GH_REPO"]
	if ghRepo == "" && segCtx.ghRepo != "" {
		ghRepo = strings.TrimSpace(segCtx.ghRepo)
		ghRepoRaw = segCtx.ghRepoRaw
	}
	if ghRepo != "" {
		d, vh, blocked := e.checkGHRepoTarget(snap, ghRepo, ghRepoRaw, hostOverride, "GH_REPO")
		if blocked {
			return gitGHSegmentResult{matched: true, hasDecision: true, decision: d}
		}
		if vh != "" {
			verifiedHosts = append(verifiedHosts, vh)
		}
	}

	// 2. Scan for --repo / -R flags anywhere before "--".
	endOpts := false
	for i := 0; i < len(pc.args); i++ {
		a := pc.args[i]
		ra := pc.rawArgs[i]
		if !endOpts && a == "--" {
			endOpts = true
			continue
		}
		if endOpts {
			break
		}
		var val, rawVal string
		switch {
		case a == "--repo" || a == "-R":
			if i+1 < len(pc.args) {
				val = pc.args[i+1]
				rawVal = pc.rawArgs[i+1]
				i++
			}
		case strings.HasPrefix(a, "--repo="):
			val = strings.TrimPrefix(a, "--repo=")
			rawVal = strings.TrimPrefix(ra, "--repo=")
		case strings.HasPrefix(a, "-R="):
			val = strings.TrimPrefix(a, "-R=")
			rawVal = strings.TrimPrefix(ra, "-R=")
		case strings.HasPrefix(a, "-R") && len(a) > 2:
			val = a[2:]
			rawVal = ra
		}
		if val != "" {
			d, vh, blocked := e.checkGHRepoTarget(snap, val, rawVal, hostOverride, "--repo")
			if blocked {
				return gitGHSegmentResult{matched: true, hasDecision: true, decision: d}
			}
			if vh != "" {
				verifiedHosts = append(verifiedHosts, vh)
			}
		}
	}

	// Identify gh subcommand(s) (skipping leading flags).
	var subCmds []string
	subIdx := -1
	for i := 0; i < len(pc.args); i++ {
		a := pc.args[i]
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") {
			if a == "--repo" || a == "-R" || a == "--hostname" {
				i++
			}
			continue
		}
		if subIdx < 0 {
			subIdx = i
		}
		subCmds = append(subCmds, strings.ToLower(a))
		if len(subCmds) >= 2 {
			break
		}
	}

	if len(subCmds) == 0 {
		return gitGHSegmentResult{matched: len(verifiedHosts) > 0, verifiedHosts: verifiedHosts}
	}

	// 3. Gate `gh gist create` / `gh gist edit` when tainted even if github.com / api.github.com is allowlisted.
	if subCmds[0] == "gist" && len(subCmds) >= 2 && (subCmds[1] == "create" || subCmds[1] == "edit") {
		const entity = "gh_gist"
		if snap != nil {
			if _, denied := snap.DeniedTokens[entity]; denied {
				return gitGHSegmentResult{
					matched:     true,
					hasDecision: true,
					decision: Decision{
						Action: ActionBlock,
						RuleID: "TAINT_DENIED_ENTITY",
						Reason: "entity gh_gist was denied for this session",
						Entity: entity,
					},
				}
			}
			if _, trusted := snap.TrustedTokens[entity]; trusted {
				return gitGHSegmentResult{matched: true, verifiedHosts: verifiedHosts}
			}
		}
		if !e.isRuleDisabled("TAINT_UNTRUSTED_GH_REPO") {
			return gitGHSegmentResult{
				matched:     true,
				hasDecision: true,
				decision: Decision{
					Action: e.gateAction(),
					RuleID: "TAINT_UNTRUSTED_GH_REPO",
					Reason: fmt.Sprintf("tainted session invoked gh gist %s", subCmds[1]),
					Entity: entity,
				},
			}
		}
	}

	// 4. Inspect `gh api` endpoint for explicit `repos/<owner>/<repo>` targeting another repository.
	if subCmds[0] == "api" && subIdx >= 0 {
		apiArgs := pc.args[subIdx+1:]
		apiRawArgs := pc.rawArgs[subIdx+1:]
		endpoint, rawEndpoint := extractGHAPIEndpoint(apiArgs, apiRawArgs)
		if endpoint != "" {
			if targetHost, targetSlug, found := extractGHAPIRepoTarget(endpoint, hostOverride); found {
				targetStr := targetSlug
				if targetHost != "" {
					targetStr = targetHost + "/" + targetSlug
				}
				d, vh, blocked := e.checkGHRepoTarget(snap, targetStr, rawEndpoint, hostOverride, "gh api")
				if blocked {
					return gitGHSegmentResult{matched: true, hasDecision: true, decision: d}
				}
				if vh != "" {
					verifiedHosts = append(verifiedHosts, vh)
				}
			}
		}
	}

	return gitGHSegmentResult{
		matched:       true,
		verifiedHosts: verifiedHosts,
	}
}

func extractGHAPIEndpoint(args, rawArgs []string) (string, string) {
	endOpts := false
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !endOpts && a == "--" {
			endOpts = true
			continue
		}
		if !endOpts && strings.HasPrefix(a, "-") {
			switch a {
			case "-X", "--method", "-H", "--header", "-f", "--raw-field", "-F", "--field",
				"--input", "-q", "--jq", "-t", "--template", "--cache", "--hostname", "-p", "--preview":
				i++
			}
			continue
		}
		return a, rawArgs[i]
	}
	return "", ""
}

func extractGHAPIRepoTarget(endpoint, hostOverride string) (host, slug string, ok bool) {
	ep := strings.TrimSpace(endpoint)
	if ep == "" {
		return "", "", false
	}
	path := ep
	if strings.Contains(ep, "://") {
		u, err := url.Parse(ep)
		if err != nil {
			return "", "", false
		}
		host = taint.NormalizeHost(u.Hostname())
		path = u.Path
	} else if hostOverride != "" {
		host = taint.NormalizeHost(hostOverride)
	}
	m := reGHAPIRepos.FindStringSubmatch(path)
	if len(m) < 3 {
		return "", "", false
	}
	owner, repo := m[1], m[2]
	// Ignore gh's built-in current-repo placeholders ({owner}/{repo} or :owner/:repo).
	if (strings.HasPrefix(owner, "{") && strings.HasSuffix(owner, "}")) ||
		(strings.HasPrefix(repo, "{") && strings.HasSuffix(repo, "}")) ||
		strings.HasPrefix(owner, ":") || strings.HasPrefix(repo, ":") {
		return "", "", false
	}
	return host, strings.ToLower(owner) + "/" + strings.ToLower(strings.TrimSuffix(repo, ".git")), true
}
