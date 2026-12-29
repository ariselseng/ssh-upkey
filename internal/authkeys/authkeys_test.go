package authkeys

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
)

func sshString(s []byte) []byte {
	b := make([]byte, 4+len(s))
	binary.BigEndian.PutUint32(b, uint32(len(s)))
	copy(b[4:], s)
	return b
}

func fakeBlob(kt string, extra ...byte) []byte {
	b := sshString([]byte(kt))
	return append(b, extra...)
}

func pubLine(kt string, blob []byte, comment string) string {
	return kt + " " + base64.StdEncoding.EncodeToString(blob) + comment
}

func TestParseOptionsAndPreservation(t *testing.T) {
	blob1 := fakeBlob("ssh-ed25519", 1, 2, 3)
	blob2 := fakeBlob("ssh-rsa", 4, 5, 6, 7)
	data := []byte("# comment\r\n" +
		`command="echo hello, world",from="10.0.0.0/8",no-pty ` + pubLine("ssh-ed25519", blob1, " old comment") + "\r\n" +
		"\n" +
		`restrict,environment="A=b c" ` + pubLine("ssh-ed25519", fakeBlob("ssh-ed25519", 9), "") + "\n" +
		pubLine("ssh-rsa", blob2, " without newline"))
	f := Parse(data)
	if !bytes.Equal(f.Bytes(), data) {
		t.Fatal("Parse+Bytes is not byte exact")
	}
	entries := f.ParseEntries()
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(entries), entries)
	}
	wantOpts := `command="echo hello, world",from="10.0.0.0/8",no-pty`
	if string(entries[0].OptionsRaw) != wantOpts {
		t.Errorf("options=%q want %q", entries[0].OptionsRaw, wantOpts)
	}
	if string(entries[0].RestRaw) != " old comment" {
		t.Errorf("rest=%q", entries[0].RestRaw)
	}
	if !bytes.Equal(entries[0].Blob, blob1) {
		t.Error("blob1 mismatch")
	}
	if string(entries[1].OptionsRaw) != `restrict,environment="A=b c"` {
		t.Errorf("options2=%q", entries[1].OptionsRaw)
	}
	if len(entries[2].OptionsRaw) != 0 {
		t.Errorf("entry3 should have no options, got %q", entries[2].OptionsRaw)
	}
	if string(entries[2].RestRaw) != " without newline" {
		t.Errorf("rest3=%q", entries[2].RestRaw)
	}
	if got := f.FindBlob(blob1); len(got) != 1 || got[0].LineIndex != 1 {
		t.Errorf("FindBlob(blob1)=%+v", got)
	}
	if got := f.FindBlob(fakeBlob("ssh-ed25519", 1, 2, 3, 4)); len(got) != 0 {
		t.Errorf("FindBlob prefix collision: %+v", got)
	}
}

func TestReplaceAppendRemoveMissingNewline(t *testing.T) {
	oldBlob := fakeBlob("ssh-ed25519", 1)
	newBlob := fakeBlob("ssh-mldsa44-ed25519", 2)
	data := []byte("no-pty " + pubLine("ssh-ed25519", oldBlob, " comment"))
	f := Parse(data)
	e := f.FindBlob(oldBlob)[0]
	line := ReplacementLine(e, "ssh-mldsa44-ed25519", newBlob)
	wantLine := "no-pty " + pubLine("ssh-mldsa44-ed25519", newBlob, " comment")
	if string(line) != wantLine {
		t.Fatalf("replacement=%q want %q", line, wantLine)
	}
	f.AppendLine(line)
	out := f.Bytes()
	want := string(data) + "\n" + wantLine + "\n"
	if string(out) != want {
		t.Fatalf("append with missing EOL:\n got %q\nwant %q", out, want)
	}
	f2 := Parse(out)
	if len(f2.ParseEntries()) != 2 {
		t.Fatal("new key merged with old line or missing")
	}
	if err := f2.RemoveLine(e.LineIndex); err != nil {
		t.Fatal(err)
	}
	wantAfter := wantLine + "\n"
	if string(f2.Bytes()) != wantAfter {
		t.Fatalf("after remove=%q want %q", f2.Bytes(), wantAfter)
	}
	if err := f2.RemoveLine(99); err == nil {
		t.Fatal("expected out-of-range error")
	}
}

func TestRemoveLastUnterminatedLine(t *testing.T) {
	blob1 := fakeBlob("ssh-ed25519", 1)
	blob2 := fakeBlob("ssh-ed25519", 2)
	data := []byte(pubLine("ssh-ed25519", blob1, "") + "\n" + pubLine("ssh-ed25519", blob2, ""))
	f := Parse(data)
	if err := f.RemoveLine(1); err != nil {
		t.Fatal(err)
	}
	want := pubLine("ssh-ed25519", blob1, "") + "\n"
	if string(f.Bytes()) != want {
		t.Fatalf("got %q want %q", f.Bytes(), want)
	}
}

func TestParseRejectsBadLines(t *testing.T) {
	blob := fakeBlob("ssh-ed25519", 1)
	good := pubLine("ssh-ed25519", blob, "")
	cases := []string{
		"",
		"# " + good,
		"command=\"unterminated " + good,
		"ssh-rsa " + base64.StdEncoding.EncodeToString(blob),
		"ssh-ed25519 not-base64!",
		"ssh-ed25519 " + base64.StdEncoding.EncodeToString(blob) + "x",
		"\x00" + good,
	}
	for _, c := range cases {
		if e, ok := parseEntry([]byte(c)); ok {
			t.Errorf("parseEntry(%q) unexpectedly succeeded: %+v", c, e)
		}
	}
	if _, ok := parseEntry([]byte(`command="x y" ` + good)); !ok {
		t.Error("valid quoted option line was rejected")
	}
}

func TestPubKeyAndFingerprint(t *testing.T) {
	blob := fakeBlob("ssh-ed25519", 1, 2, 3)
	line := PublicKeyLine("ssh-ed25519", blob)
	kt, got, ok := ParsePublicKey(append([]byte("# c\n"), line...))
	if !ok || kt != "ssh-ed25519" || !bytes.Equal(got, blob) {
		t.Fatalf("ParsePublicKey: %q %x %v", kt, got, ok)
	}
	fp := Fingerprint(blob)
	if !strings.HasPrefix(fp, "SHA256:") || strings.Contains(fp, "=") {
		t.Fatalf("bad fingerprint %q", fp)
	}
	if NormalizeFingerprint(" "+fp+"= ") != fp {
		t.Fatalf("normalize failed for %q", fp)
	}
}

func TestRSABits(t *testing.T) {
	// mpint 0x01, then a 4096-bit positive modulus with a leading zero byte.
	mod := make([]byte, 513)
	mod[0] = 0
	mod[1] = 0x80
	blob := fakeBlob("ssh-rsa")
	blob = append(blob, sshString([]byte{1})...)
	blob = append(blob, sshString(mod)...)
	bits, err := RSABits(blob)
	if err != nil {
		t.Fatal(err)
	}
	if bits != 4096 {
		t.Fatalf("bits=%d want 4096", bits)
	}
	if b, err := RSABits(fakeBlob("ssh-ed25519", 1)); err != nil || b != 0 {
		t.Fatalf("non-RSA bits=%d err=%v", b, err)
	}
}

func FuzzParse(f *testing.F) {
	blob := fakeBlob("ssh-ed25519", 1, 2)
	f.Add([]byte(pubLine("ssh-ed25519", blob, " c")))
	f.Add([]byte(`command="a b",no-pty ` + pubLine("ssh-ed25519", blob, "")))
	f.Add([]byte("missing newline"))
	f.Fuzz(func(t *testing.T, data []byte) {
		file := Parse(data)
		if !bytes.Equal(file.Bytes(), data) {
			t.Fatal("round trip changed bytes")
		}
		clone := file.Clone()
		if !bytes.Equal(clone.Bytes(), data) {
			t.Fatal("clone changed bytes")
		}
		entries := file.ParseEntries()
		for _, e := range entries {
			if e.LineIndex < 0 || e.LineIndex >= len(file.Lines) {
				t.Fatal("bad line index")
			}
			if kt, err := KeyTypeFromBlob(e.Blob); err != nil || kt != e.KeyType {
				t.Fatal("entry key type mismatch")
			}
			line := ReplacementLine(e, e.KeyType, e.Blob)
			if !bytes.Contains(line, []byte(e.KeyType+" ")) {
				t.Fatal("replacement line missing key type")
			}
			if len(e.OptionsRaw) > 0 && !bytes.HasPrefix(line, e.OptionsRaw) {
				t.Fatal("replacement line lost options")
			}
		}
		appended := file.Clone()
		appended.AppendLine([]byte("x"))
		_ = appended.Bytes()
		_, _, _ = ParsePublicKey(data)
	})
}
