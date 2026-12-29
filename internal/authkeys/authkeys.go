// Package authkeys parses and edits OpenSSH authorized_keys files without
// changing unrelated bytes. It follows sshd(8)'s AUTHORIZED_KEYS FILE FORMAT:
// [options] keytype base64-key [comment].
package authkeys

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"strings"
)

// Line is one physical line. Content excludes the line ending.
type Line struct {
	Content []byte
	EOL     []byte // "\n", "\r\n" or "" for a final unterminated line
}

// File is an authorized_keys file split into physical lines.
type File struct {
	Lines []Line
}

// Entry is a parsed public-key entry within a File.
type Entry struct {
	LineIndex  int
	OptionsRaw []byte
	KeyType    string
	Blob       []byte
	RestRaw    []byte // whitespace + comment after the base64 token
}

// Parse splits data into exact physical lines.
func Parse(data []byte) *File {
	f := &File{}
	start := 0
	for i := 0; i < len(data); i++ {
		if data[i] != '\n' {
			continue
		}
		content := data[start:i]
		eol := []byte("\n")
		if len(content) > 0 && content[len(content)-1] == '\r' {
			content = content[:len(content)-1]
			eol = []byte("\r\n")
		}
		f.Lines = append(f.Lines, Line{Content: append([]byte(nil), content...), EOL: eol})
		start = i + 1
	}
	if start < len(data) {
		f.Lines = append(f.Lines, Line{Content: append([]byte(nil), data[start:]...)})
	}
	return f
}

// Bytes serializes the file byte-for-byte.
func (f *File) Bytes() []byte {
	var b bytes.Buffer
	for _, l := range f.Lines {
		b.Write(l.Content)
		b.Write(l.EOL)
	}
	return b.Bytes()
}

// Clone returns a deep copy.
func (f *File) Clone() *File {
	n := &File{Lines: make([]Line, len(f.Lines))}
	for i, l := range f.Lines {
		n.Lines[i] = Line{Content: append([]byte(nil), l.Content...), EOL: append([]byte(nil), l.EOL...)}
	}
	return n
}

func isWS(c byte) bool { return c == ' ' || c == '\t' }

func skipWS(s []byte, i int) int {
	for i < len(s) && isWS(s[i]) {
		i++
	}
	return i
}

func tokenEnd(s []byte, i int) int {
	for i < len(s) && !isWS(s[i]) {
		i++
	}
	return i
}

// ParseLine parses one authorized_keys line without its line ending.
func ParseLine(content []byte) (Entry, bool) { return parseEntry(content) }

// ParseEntries returns all valid public-key lines in file order.
func (f *File) ParseEntries() []Entry {
	var out []Entry
	for i, l := range f.Lines {
		if e, ok := parseEntry(l.Content); ok {
			e.LineIndex = i
			out = append(out, e)
		}
	}
	return out
}

// FindBlob returns all entries whose decoded key blob equals blob exactly.
func (f *File) FindBlob(blob []byte) []Entry {
	var out []Entry
	for _, e := range f.ParseEntries() {
		if bytes.Equal(e.Blob, blob) {
			out = append(out, e)
		}
	}
	return out
}

// parseEntry parses a single line without its line ending.
func parseEntry(s []byte) (Entry, bool) {
	if bytes.IndexByte(s, 0) >= 0 {
		return Entry{}, false
	}
	start := skipWS(s, 0)
	if start >= len(s) || s[start] == '#' {
		return Entry{}, false
	}

	// Fast path: no options, the line starts with the key type.
	if e, ok := parseKeyFields(s, start); ok {
		e.OptionsRaw = nil
		return e, true
	}

	// Options end at the first unquoted whitespace. Double-quoted option
	// values may contain spaces; backslash escapes the next byte in quotes.
	inQuote, escaped := false, false
	optEnd := -1
	for i := start; i < len(s); i++ {
		c := s[i]
		if inQuote {
			if escaped {
				escaped = false
				continue
			}
			switch c {
			case '\\':
				escaped = true
			case '"':
				inQuote = false
			}
			continue
		}
		if c == '"' {
			inQuote = true
			continue
		}
		if isWS(c) {
			optEnd = i
			break
		}
	}
	if optEnd < 0 || inQuote || escaped {
		return Entry{}, false
	}
	if !validOptionsToken(s[start:optEnd]) {
		return Entry{}, false
	}
	e, ok := parseKeyFields(s, skipWS(s, optEnd))
	if !ok {
		return Entry{}, false
	}
	e.OptionsRaw = append([]byte(nil), s[start:optEnd]...)
	return e, true
}

// validOptionsToken is a conservative sanity check: options are comma-separated
// specs, may contain quoted strings, and must not contain NUL or new control
// characters. The raw bytes are otherwise preserved verbatim.
func validOptionsToken(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 && c != '\t' {
			return false
		}
		if c == 0x7f {
			return false
		}
	}
	return true
}

func parseKeyFields(s []byte, pos int) (Entry, bool) {
	pos = skipWS(s, pos)
	ks := pos
	ke := tokenEnd(s, ks)
	if ke == ks || ke >= len(s) {
		return Entry{}, false
	}
	bs := skipWS(s, ke)
	if bs >= len(s) {
		return Entry{}, false
	}
	be := tokenEnd(s, bs)
	if be == bs {
		return Entry{}, false
	}
	keyType := string(s[ks:ke])
	blob, err := decodeBase64Token(s[bs:be])
	if err != nil {
		return Entry{}, false
	}
	embedded, err := KeyTypeFromBlob(blob)
	if err != nil || embedded != keyType {
		return Entry{}, false
	}
	return Entry{
		KeyType: keyType,
		Blob:    blob,
		RestRaw: append([]byte(nil), s[be:]...),
	}, true
}

func decodeBase64Token(tok []byte) ([]byte, error) {
	if len(tok) == 0 || len(tok) > 64*1024*1024 {
		return nil, errors.New("invalid base64 token length")
	}
	for _, c := range tok {
		if c >= 0x80 || c <= 0x20 {
			return nil, errors.New("invalid base64 character")
		}
	}
	b, err := base64.StdEncoding.DecodeString(string(tok))
	if err == nil {
		return b, nil
	}
	b, err = base64.RawStdEncoding.DecodeString(string(tok))
	if err != nil {
		return nil, err
	}
	return b, nil
}

// KeyTypeFromBlob extracts the first SSH wire-format string (the key type).
func KeyTypeFromBlob(blob []byte) (string, error) {
	s, rest, err := readString(blob)
	if err != nil {
		return "", err
	}
	if len(s) == 0 || len(rest) == 0 {
		return "", errors.New("empty or truncated key blob")
	}
	for _, c := range s {
		if c < 0x21 || c > 0x7e {
			return "", errors.New("invalid key type")
		}
	}
	return string(s), nil
}

func readString(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("truncated ssh string length")
	}
	n := binary.BigEndian.Uint32(b[:4])
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, errors.New("truncated ssh string")
	}
	return b[4 : 4+int(n)], b[4+int(n):], nil
}

func readMPInt(b []byte) ([]byte, []byte, error) {
	s, rest, err := readString(b)
	if err != nil {
		return nil, nil, err
	}
	if len(s) > 0 && s[0]&0x80 != 0 {
		return nil, nil, errors.New("negative mpint")
	}
	return s, rest, nil
}

// RSABits returns the modulus size of an ssh-rsa public key blob. Other key
// types return 0 and a nil error.
func RSABits(blob []byte) (int, error) {
	kt, err := KeyTypeFromBlob(blob)
	if err != nil {
		return 0, err
	}
	if kt != "ssh-rsa" {
		return 0, nil
	}
	rest := blob[4+len(kt):]
	_, rest, err = readMPInt(rest) // e
	if err != nil {
		return 0, err
	}
	n, _, err := readMPInt(rest)
	if err != nil {
		return 0, fmt.Errorf("rsa modulus: %w", err)
	}
	for len(n) > 0 && n[0] == 0 {
		n = n[1:]
	}
	if len(n) == 0 {
		return 0, errors.New("empty rsa modulus")
	}
	return (len(n)-1)*8 + bits.Len8(n[0]), nil
}

// KeyBits returns the logical size for report/ranking purposes: RSA modulus
// bits for ssh-rsa, otherwise 0.
func KeyBits(blob []byte) (int, error) { return RSABits(blob) }

// Fingerprint returns the OpenSSH SHA256 fingerprint of a public key blob.
func Fingerprint(blob []byte) string {
	sum := sha256.Sum256(blob)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// NormalizeFingerprint canonicalizes an OpenSSH SHA256 fingerprint token.
func NormalizeFingerprint(fp string) string {
	fp = strings.TrimSpace(fp)
	if !strings.HasPrefix(fp, "SHA256:") {
		return ""
	}
	body := strings.TrimRight(strings.TrimPrefix(fp, "SHA256:"), "=")
	if body == "" {
		return ""
	}
	for _, c := range body {
		if !(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '+' && c != '/' {
			return ""
		}
	}
	return "SHA256:" + body
}

// PublicKeyLine returns the canonical "keytype base64\n" representation.
func PublicKeyLine(keyType string, blob []byte) []byte {
	return []byte(keyType + " " + base64.StdEncoding.EncodeToString(blob) + "\n")
}

// ParsePublicKey parses lines such as ~/.ssh/id_*.pub and ssh-add -L output.
// It returns the first valid key. Options are not accepted.
func ParsePublicKey(data []byte) (keyType string, blob []byte, ok bool) {
	for _, l := range bytes.Split(data, []byte("\n")) {
		l = bytes.TrimSuffix(l, []byte("\r"))
		s := bytes.TrimLeft(l, " \t")
		if len(s) == 0 || s[0] == '#' {
			continue
		}
		e, ok := parseKeyFields(s, 0)
		if !ok || len(e.OptionsRaw) != 0 {
			continue
		}
		// Ensure nothing but the key and optional comment follows.
		rest := e.RestRaw
		if len(rest) > 0 && !isWS(rest[0]) {
			continue
		}
		return e.KeyType, e.Blob, true
	}
	return "", nil, false
}

// ReplacementLine builds the new authorized_keys line reusing the old line's
// raw options and comment spacing/comment.
func ReplacementLine(old Entry, newKeyType string, newBlob []byte) []byte {
	var b bytes.Buffer
	if len(old.OptionsRaw) > 0 {
		b.Write(old.OptionsRaw)
		b.WriteByte(' ')
	}
	b.WriteString(newKeyType)
	b.WriteByte(' ')
	b.WriteString(base64.StdEncoding.EncodeToString(newBlob))
	b.Write(old.RestRaw)
	return b.Bytes()
}

// AppendLine appends content as a new line. If the existing last line lacks a
// line ending, one is inserted first so the new key cannot merge with it.
func (f *File) AppendLine(content []byte) {
	if len(f.Lines) > 0 && len(f.Lines[len(f.Lines)-1].EOL) == 0 {
		f.Lines[len(f.Lines)-1].EOL = []byte("\n")
	}
	f.Lines = append(f.Lines, Line{Content: append([]byte(nil), content...), EOL: []byte("\n")})
}

// RemoveLine removes one physical line. If it is the final line with no EOL,
// the previous line keeps its existing ending.
func (f *File) RemoveLine(i int) error {
	if i < 0 || i >= len(f.Lines) {
		return fmt.Errorf("line index %d out of range", i)
	}
	f.Lines = append(f.Lines[:i], f.Lines[i+1:]...)
	return nil
}
