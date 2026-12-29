// Package sshutil parses OpenSSH command output and sanitizes untrusted text
// before it is printed.
package sshutil

import (
	"strings"
	"unicode"
)

// ServerInfo is the authentication-relevant information from an ssh -vvv log.
type ServerInfo struct {
	SigAlgs        []string
	HasSigAlgs     bool
	Authenticated  bool
	KeyType        string // as printed by ssh, e.g. ED25519 (diagnostic only)
	Ident          string // identity filename from the log (diagnostic only)
	Fingerprint    string // normalized SHA256:... of the accepted key
	SigningAlg     string // signature algorithm actually used
	KexAlg         string // negotiated key exchange algorithm
	acceptedCount  int
	lastAcceptedFP string
	lastAccType    string
	lastAccIdent   string
	lastSigning    string
}

// ParseDebugLog extracts server-sig-algs, the accepted key fingerprint and the
// signing algorithm from OpenSSH -vvv output.
func ParseDebugLog(data []byte) ServerInfo {
	var info ServerInfo
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSuffix(raw, "\r")

		if v, ok := markerValue(line, "server-sig-algs=<", ">"); ok {
			info.SigAlgs = splitAlgs(v)
			info.HasSigAlgs = true
		} else if v, ok := markerValue(line, "server-sig-algs:", ""); ok {
			// Older or alternative formatting: "server-sig-algs: a,b,c".
			info.SigAlgs = splitAlgs(v)
			info.HasSigAlgs = true
		}

		if v, ok := markerValue(line, "kex: algorithm:", ""); ok {
			if fields := strings.Fields(v); len(fields) > 0 && validAlgToken(fields[0]) {
				info.KexAlg = fields[0]
			}
		}

		if i := strings.Index(line, "Server accepts key:"); i >= 0 {
			rest := strings.TrimSpace(line[i+len("Server accepts key:"):])
			fields := strings.Fields(rest)
			for fi, f := range fields {
				if !strings.HasPrefix(f, "SHA256:") {
					continue
				}
				fp := NormalizeFingerprint(f)
				if fp == "" {
					continue
				}
				info.acceptedCount++
				info.lastAcceptedFP = fp
				if fi > 0 {
					info.lastAccType = fields[fi-1]
					info.lastAccIdent = strings.Join(fields[:fi-1], " ")
				} else {
					info.lastAccType, info.lastAccIdent = "", ""
				}
				break
			}
		}

		if i := strings.Index(line, "signing using "); i >= 0 {
			rest := line[i+len("signing using "):]
			if f := strings.Fields(rest); len(f) > 0 {
				info.lastSigning = strings.Trim(f[0], ".,;\"'")
			}
		}

		if strings.Contains(line, "Authenticated to ") {
			info.Authenticated = true
			if info.lastAcceptedFP != "" {
				info.Fingerprint = info.lastAcceptedFP
				info.KeyType = info.lastAccType
				info.Ident = info.lastAccIdent
			}
			if info.lastSigning != "" {
				info.SigningAlg = info.lastSigning
			}
		}
	}
	if info.Fingerprint == "" && info.lastAcceptedFP != "" {
		// Be tolerant of clients that omit the "Authenticated to" line.
		info.Fingerprint = info.lastAcceptedFP
		info.KeyType = info.lastAccType
		info.Ident = info.lastAccIdent
	}
	if info.SigningAlg == "" {
		info.SigningAlg = info.lastSigning
	}
	return info
}

func markerValue(line, prefix, close string) (string, bool) {
	i := strings.Index(line, prefix)
	if i < 0 {
		return "", false
	}
	rest := line[i+len(prefix):]
	if close != "" {
		j := strings.Index(rest, close)
		if j < 0 {
			return "", false
		}
		rest = rest[:j]
	}
	return strings.TrimSpace(rest), true
}

func validAlgToken(p string) bool {
	if p == "" {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] <= 0x20 || p[i] >= 0x7f {
			return false
		}
	}
	return true
}

func splitAlgs(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		// Algorithm names are printable ASCII tokens. Reject control
		// characters or junk that a hostile server could put in EXT_INFO.
		if validAlgToken(p) {
			out = append(out, p)
		}
	}
	return out
}

// NormalizeFingerprint canonicalizes an SSH SHA256 fingerprint. Accepts the
// bare base64 form as well as the SHA256: prefix, with or without padding.
func NormalizeFingerprint(fp string) string {
	fp = strings.TrimSpace(fp)
	fp = strings.TrimPrefix(fp, "SHA256:")
	fp = strings.TrimRight(fp, "=")
	if fp == "" {
		return ""
	}
	for _, c := range fp {
		if !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '+' && c != '/' {
			return ""
		}
	}
	return "SHA256:" + fp
}

// ConfigView is the subset of `ssh -G <host>` output we use.
type ConfigView struct {
	IdentityFiles []string
	PKA           []string
	// LegacyPKA is true when ssh -G emitted the pre-8.5 option name
	// "pubkeyacceptedkeytypes" instead of "pubkeyacceptedalgorithms".
	LegacyPKA bool
}

// ParseConfigView parses `ssh -G` output.
func ParseConfigView(data []byte) ConfigView {
	var v ConfigView
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" {
			continue
		}
		key, val, _ := strings.Cut(line, " ")
		val = strings.TrimSpace(val)
		switch strings.ToLower(key) {
		case "identityfile":
			if val != "" {
				v.IdentityFiles = append(v.IdentityFiles, val)
			}
		case "pubkeyacceptedalgorithms":
			v.PKA = append(v.PKA, splitAlgs(val)...)
		case "pubkeyacceptedkeytypes":
			v.PKA = append(v.PKA, splitAlgs(val)...)
			v.LegacyPKA = true
		}
	}
	return v
}

// ParseList parses newline-separated `ssh -Q ...` output.
func ParseList(data []byte) []string {
	var out []string
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// Sanitize makes untrusted text safe for a single terminal line: control
// characters and Unicode format controls are replaced, and long output is
// truncated.
func Sanitize(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		} else if unicode.IsControl(r) || unicode.In(r, unicode.Cf) || r == unicode.ReplacementChar {
			r = '?'
		}
		if n >= 500 {
			b.WriteString("...")
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

// ShortError extracts a short, sanitized explanation from ssh stderr/debug
// output rather than dumping the whole log.
func ShortError(stderr []byte) string {
	text := string(stderr)
	patterns := []string{
		"REMOTE HOST IDENTIFICATION HAS CHANGED",
		"Host key verification failed",
		"Permission denied",
		"Too many authentication failures",
		"Connection timed out",
		"Operation timed out",
		"Connection refused",
		"Could not resolve hostname",
		"No route to host",
		"Network is unreachable",
		"Connection closed",
		"Connection reset",
		"Load key",
		"invalid format",
	}
	for _, p := range patterns {
		if i := strings.Index(text, p); i >= 0 {
			line := text[i:]
			if j := strings.IndexByte(line, '\n'); j >= 0 {
				line = line[:j]
			}
			return Sanitize(line)
		}
	}
	// Fall back to the last non-debug line.
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		l := strings.TrimSpace(lines[i])
		if l == "" || strings.HasPrefix(l, "debug") || strings.HasPrefix(l, "Pseudo-terminal") {
			continue
		}
		return Sanitize(l)
	}
	return "ssh failed"
}
