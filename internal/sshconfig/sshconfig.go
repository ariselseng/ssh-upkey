// Package sshconfig reads concrete host aliases from ~/.ssh/config (including
// Include files) and manages ssh-upkey's Host blocks directly in ~/.ssh/config.
package sshconfig

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
)

// ValidateHost rejects host arguments that are unsafe as ssh destinations,
// ssh_config tokens, or log fields. It accepts aliases, DNS names, IP literals
// (including IPv6 with a zone) and the ssh destination form user@host. It does
// not accept ports, globs, whitespace, control characters, shell/config
// metacharacters, or a leading dash.
func ValidateHost(h string) error {
	if h == "" {
		return errors.New("empty hostname")
	}
	if len(h) > 1024 {
		return errors.New("hostname is too long")
	}
	if strings.Count(h, "@") > 1 {
		return errors.New("hostname contains more than one '@'")
	}
	if user, host, ok := strings.Cut(h, "@"); ok {
		if user == "" {
			return errors.New("username before '@' is empty")
		}
		if err := validateHostComponent(user); err != nil {
			return fmt.Errorf("username: %w", err)
		}
		if strings.Contains(host, ":") && net.ParseIP(stripIPv6Zone(host)) == nil {
			return errors.New("port syntax is not supported in user@host; use a Host alias")
		}
		h = host
	}
	return validateHostComponent(h)
}

func stripIPv6Zone(host string) string {
	if i := strings.LastIndexByte(host, '%'); i >= 0 {
		return host[:i]
	}
	return host
}

func validateHostComponent(h string) error {
	if h == "" {
		return errors.New("hostname is empty")
	}
	if strings.HasPrefix(h, "-") {
		return errors.New("hostname cannot start with '-'")
	}
	for _, r := range h {
		if r == unicode.ReplacementChar || unicode.IsControl(r) || unicode.IsSpace(r) {
			return errors.New("hostname contains control characters or whitespace")
		}
		if strings.ContainsRune(`*?[]!@#"'\\$`+"`"+`;|&<>(){},=~/`, r) {
			return fmt.Errorf("hostname contains unsupported character %q", r)
		}
	}
	return nil
}

// ConfigLine splits one ssh_config line into keyword and arguments. It handles
// "Keyword=value", double-quoted arguments, backslash escapes inside quotes and
// comments starting with # outside quotes.
func ConfigLine(line string) (keyword string, args []string, ok bool, err error) {
	line = strings.TrimSuffix(line, "\r")
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i >= len(line) || line[i] == '#' {
		return "", nil, false, nil
	}
	ks := i
	for i < len(line) && line[i] != ' ' && line[i] != '\t' && line[i] != '=' {
		i++
	}
	keyword = line[ks:i]
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	if i < len(line) && line[i] == '=' {
		i++
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
	}
	for {
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
		if i >= len(line) || line[i] == '#' {
			break
		}
		var b strings.Builder
		if line[i] == '"' {
			i++
			closed := false
			for i < len(line) {
				c := line[i]
				if c == '\\' {
					i++
					if i >= len(line) {
						return "", nil, false, errors.New("unterminated escape in quoted string")
					}
					b.WriteByte(line[i])
					i++
					continue
				}
				if c == '"' {
					i++
					closed = true
					break
				}
				b.WriteByte(c)
				i++
			}
			if !closed {
				return "", nil, false, errors.New("unterminated quote")
			}
			if i < len(line) && line[i] != ' ' && line[i] != '\t' && line[i] != '#' {
				return "", nil, false, errors.New("text after closing quote")
			}
		} else {
			for i < len(line) && line[i] != ' ' && line[i] != '\t' {
				if line[i] == '"' {
					return "", nil, false, errors.New("quote in the middle of an argument")
				}
				b.WriteByte(line[i])
				i++
			}
		}
		args = append(args, b.String())
	}
	return keyword, args, true, nil
}

type lister struct {
	home      string
	hosts     []string
	hostSeen  map[string]bool
	fileDone  map[string]bool
	fileStack map[string]bool
}

// ListConcreteHosts returns literal, positive Host aliases from
// ~/.ssh/config and every Include reached from it, in first-seen order.
// Wildcard patterns, negated patterns, Match host conditions and Host lines
// that fail ValidateHost are not returned. Missing config or include files are
// treated as empty.
func ListConcreteHosts(home string) ([]string, error) {
	l := &lister{
		home:      home,
		hostSeen:  make(map[string]bool),
		fileDone:  make(map[string]bool),
		fileStack: make(map[string]bool),
	}
	cfg := filepath.Join(home, ".ssh", "config")
	if err := l.readFile(cfg, 0); err != nil {
		return nil, err
	}
	return l.hosts, nil
}

func (l *lister) readFile(path string, depth int) error {
	const maxIncludeDepth = 16
	if depth > maxIncludeDepth {
		return fmt.Errorf("include depth too deep in %s", path)
	}
	clean := filepath.Clean(path)
	key := clean
	if eval, err := filepath.EvalSymlinks(clean); err == nil {
		key = eval
	}
	if l.fileStack[key] {
		return fmt.Errorf("circular Include of %s", path)
	}
	if l.fileDone[key] {
		return nil
	}
	data, err := os.ReadFile(clean)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	l.fileStack[key] = true
	defer delete(l.fileStack, key)
	l.fileDone[key] = true

	// Include inside a Host or Match block is conditional and must not add
	// hosts unconditionally to --all. Each file starts at top level.
	inConditional := false
	for n, raw := range strings.Split(string(data), "\n") {
		kw, args, ok, perr := ConfigLine(raw)
		if perr != nil {
			return fmt.Errorf("%s:%d: %w", clean, n+1, perr)
		}
		if !ok {
			continue
		}
		switch strings.ToLower(kw) {
		case "host":
			// A bare "Host *" (including the reset line at the end of every
			// ssh-upkey managed block) matches every host and restores
			// top-level context, so a following Include is unconditional.
			if len(args) == 1 && args[0] == "*" {
				inConditional = false
				continue
			}
			inConditional = true
			for _, pat := range args {
				if pat == "" || strings.HasPrefix(pat, "!") || strings.ContainsAny(pat, "*?[") {
					continue
				}
				if err := ValidateHost(pat); err != nil {
					continue
				}
				if !l.hostSeen[pat] {
					l.hostSeen[pat] = true
					l.hosts = append(l.hosts, pat)
				}
			}
		case "match":
			inConditional = true
		case "include":
			if inConditional {
				continue
			}
			for _, arg := range args {
				matches, ierr := l.expandInclude(arg)
				if ierr != nil {
					return fmt.Errorf("%s:%d: %w", clean, n+1, ierr)
				}
				for _, m := range matches {
					fi, serr := os.Stat(m)
					if serr != nil {
						if errors.Is(serr, os.ErrNotExist) {
							continue
						}
						return serr
					}
					if fi.IsDir() {
						continue
					}
					if rerr := l.readFile(m, depth+1); rerr != nil {
						return rerr
					}
				}
			}
		}
	}
	return nil
}

func (l *lister) expandInclude(arg string) ([]string, error) {
	p := arg
	if p == "~" {
		p = l.home
	} else if strings.HasPrefix(p, "~/") {
		p = filepath.Join(l.home, p[2:])
	} else if !filepath.IsAbs(p) {
		p = filepath.Join(l.home, ".ssh", p)
	}
	matches, err := filepath.Glob(p)
	if err != nil {
		return nil, fmt.Errorf("invalid Include pattern %q: %w", arg, err)
	}
	sort.Strings(matches)
	return matches, nil
}

func markerID(host string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(host))
}

func blockBegin(host string) string { return "# ssh-upkey:begin " + markerID(host) }
func blockEnd(host string) string   { return "# ssh-upkey:end " + markerID(host) }

func quoteConfigArg(s string) (string, error) {
	for _, r := range s {
		if r == unicode.ReplacementChar || unicode.IsControl(r) {
			return "", errors.New("value contains control characters")
		}
	}
	if s != "" && !strings.ContainsAny(s, " \t#\"\\") {
		return s, nil
	}
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\', '"':
			b.WriteByte('\\')
		}
		b.WriteByte(s[i])
	}
	b.WriteByte('"')
	return b.String(), nil
}

// BuildBlock returns the managed Host block for host pointing at identityPath.
func BuildBlock(host, identityPath string) ([]byte, error) {
	if err := ValidateHost(host); err != nil {
		return nil, err
	}
	quoted, err := quoteConfigArg(identityPath)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	b.WriteString(blockBegin(host))
	b.WriteByte('\n')
	if user, hostName, ok := strings.Cut(host, "@"); ok {
		// A user@host destination needs Match so a block for root@server does not
		// override the separate admin@server account when both share Host aliases.
		b.WriteString("Match originalhost ")
		b.WriteString(hostName)
		b.WriteString(" user ")
		b.WriteString(user)
		b.WriteByte('\n')
	} else {
		b.WriteString("Host ")
		b.WriteString(host)
		b.WriteByte('\n')
	}
	b.WriteString("    IdentityFile ")
	b.WriteString(quoted)
	// Without this, ssh-agent identities are tried before the newly
	// configured IdentityFile and an old agent key can be accepted first.
	b.WriteString("\n    IdentitiesOnly yes\n")
	// Close our Host context again. ssh_config is stateful: without this,
	// following top-level lines from the user's config (for example Include
	// or global options before the first Host block) would only apply when
	// this block's Host matches. Host * has no options, it only resets the
	// active Host context.
	b.WriteString("Host *\n")
	b.WriteString(blockEnd(host))
	b.WriteByte('\n')
	return b.Bytes(), nil
}

type span struct{ start, end int }

// findBlock locates exactly one managed block for host. It returns an error
// for malformed or duplicate managed blocks.
func findBlock(data []byte, host string) (span, bool, error) {
	begin := []byte(blockBegin(host))
	end := []byte(blockEnd(host))
	var spans []span
	pos := 0
	for pos < len(data) {
		nl := bytes.IndexByte(data[pos:], '\n')
		lineEnd := len(data)
		next := len(data)
		if nl >= 0 {
			lineEnd = pos + nl
			next = lineEnd + 1
		}
		content := bytes.TrimSuffix(data[pos:lineEnd], []byte("\r"))
		if bytes.Equal(content, begin) {
			// Find matching end marker on a subsequent line.
			ep := next
			foundEnd := false
			for ep <= len(data) {
				var eLineEnd, eNext int
				if ep == len(data) {
					eLineEnd = len(data)
					eNext = len(data)
				} else {
					enl := bytes.IndexByte(data[ep:], '\n')
					if enl >= 0 {
						eLineEnd = ep + enl
						eNext = eLineEnd + 1
					} else {
						eLineEnd = len(data)
						eNext = len(data)
					}
				}
				eContent := bytes.TrimSuffix(data[ep:eLineEnd], []byte("\r"))
				if bytes.Equal(eContent, begin) {
					return span{}, false, fmt.Errorf("new begin marker before end for %s", host)
				}
				if bytes.Equal(eContent, end) {
					spans = append(spans, span{start: pos, end: eNext})
					pos = eNext
					foundEnd = true
					break
				}
				if eNext >= len(data) {
					break
				}
				ep = eNext
			}
			if !foundEnd {
				return span{}, false, fmt.Errorf("missing end marker for %s", host)
			}
			continue
		}
		if bytes.Equal(content, end) {
			return span{}, false, fmt.Errorf("end marker without begin for %s", host)
		}
		if next >= len(data) {
			break
		}
		pos = next
	}
	if len(spans) > 1 {
		return span{}, false, fmt.Errorf("multiple upkey blocks for %s", host)
	}
	if len(spans) == 0 {
		return span{}, false, nil
	}
	return spans[0], true, nil
}

// CurrentBlock returns the exact managed block bytes for host, or nil.
func CurrentBlock(data []byte, host string) ([]byte, error) {
	sp, ok, err := findBlock(data, host)
	if err != nil || !ok {
		return nil, err
	}
	return append([]byte(nil), data[sp.start:sp.end]...), nil
}

// UpsertBlock places the managed block for host at the very top of data,
// replacing any previous managed block for the same host. Placing it first is
// what makes IdentityFile/IdentitiesOnly take precedence over the user's own
// Host blocks. It returns the new content and the exact previous block bytes
// (nil if there was none).
func UpsertBlock(data []byte, host, identityPath string) ([]byte, []byte, error) {
	block, err := BuildBlock(host, identityPath)
	if err != nil {
		return nil, nil, err
	}
	sp, found, err := findBlock(data, host)
	if err != nil {
		return nil, nil, err
	}
	base := data
	var prev []byte
	if found {
		prev = append([]byte(nil), data[sp.start:sp.end]...)
		base = make([]byte, 0, len(data)-(sp.end-sp.start))
		base = append(base, data[:sp.start]...)
		base = append(base, data[sp.end:]...)
	}
	out := make([]byte, 0, len(block)+len(base))
	out = append(out, block...)
	out = append(out, base...)
	return out, prev, nil
}

// RemoveBlock removes the managed block for host, returning the new content and
// the removed block bytes.
func RemoveBlock(data []byte, host string) ([]byte, []byte, error) {
	sp, found, err := findBlock(data, host)
	if err != nil || !found {
		return append([]byte(nil), data...), nil, err
	}
	removed := append([]byte(nil), data[sp.start:sp.end]...)
	out := make([]byte, 0, len(data)-(sp.end-sp.start))
	out = append(out, data[:sp.start]...)
	out = append(out, data[sp.end:]...)
	return out, removed, nil
}

// PrependBlock puts raw (a previous managed block) at the very top of data.
func PrependBlock(data, raw []byte) []byte {
	if len(raw) == 0 {
		return append([]byte(nil), data...)
	}
	out := make([]byte, 0, len(raw)+1+len(data))
	out = append(out, raw...)
	if out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	out = append(out, data...)
	return out
}
