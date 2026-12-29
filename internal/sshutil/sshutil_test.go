package sshutil

import (
	"reflect"
	"strings"
	"testing"
)

const sampleLog = `debug1: kex: algorithm: mlkem768x25519-sha256
debug3: kex_ext_info_client_parse: server-sig-algs=<ssh-ed25519,ssh-mldsa44-ed25519,ecdsa-sha2-nistp384,rsa-sha2-512,rsa-sha2-256>
debug1: Authentications that can continue: publickey
debug1: Offering public key: /home/user/.ssh/id_ed25519 ED25519 SHA256:YVe2h1fakefirst
debug1: Server accepts key: /home/user/.ssh/id_ed25519 ED25519 SHA256:YVe2h1fakefirst
debug3: sign_and_send_pubkey: signing using ssh-ed25519 SHA256:YVe2h1fakefirst
debug1: Authentications that can continue: publickey
debug1: Offering public key: (null) ED25519 SHA256:abc+/def123=
debug1: Server accepts key: (null) ED25519 SHA256:abc+/def123= agent
debug3: sign_and_send_pubkey: signing using ssh-ed25519 SHA256:abc+/def123=
debug1: Authenticated to example.com ([192.0.2.1]:22) using "publickey".
`

func TestParseDebugLog(t *testing.T) {
	info := ParseDebugLog([]byte(sampleLog))
	if !info.HasSigAlgs || len(info.SigAlgs) != 5 || info.SigAlgs[1] != "ssh-mldsa44-ed25519" {
		t.Fatalf("sig algs=%v has=%v", info.SigAlgs, info.HasSigAlgs)
	}
	if !info.Authenticated || info.Fingerprint != "SHA256:abc+/def123" {
		t.Fatalf("auth=%v fp=%q", info.Authenticated, info.Fingerprint)
	}
	if info.SigningAlg != "ssh-ed25519" {
		t.Fatalf("signing alg=%q", info.SigningAlg)
	}
	if info.Ident != "(null)" || info.KeyType != "ED25519" {
		t.Fatalf("ident=%q type=%q", info.Ident, info.KeyType)
	}
	if info.KexAlg != "mlkem768x25519-sha256" {
		t.Fatalf("kex alg=%q", info.KexAlg)
	}
	if got := ParseDebugLog([]byte("debug1: kex: algorithm: curve25519-sha256\r\n")).KexAlg; got != "curve25519-sha256" {
		t.Fatalf("curve kex alg=%q", got)
	}
	if got := ParseDebugLog([]byte("debug1: kex: algorithm: bad\x1b[31m\n")).KexAlg; got != "" {
		t.Fatalf("invalid kex alg accepted: %q", got)
	}
	noExt := ParseDebugLog([]byte("debug1: Server accepts key: /k RSA SHA256:xyz\nAuthenticated to h using \"publickey\".\ndebug3: sign_and_send_pubkey: signing using rsa-sha2-512 SHA256:xyz\n"))
	if noExt.HasSigAlgs || noExt.Fingerprint != "SHA256:xyz" || noExt.SigningAlg != "rsa-sha2-512" {
		t.Fatalf("noExt=%+v", noExt)
	}
	if ParseDebugLog([]byte("nonsense")).Fingerprint != "" {
		t.Fatal("unexpected fingerprint")
	}
}

func TestParseConfigView(t *testing.T) {
	v := ParseConfigView([]byte("hostname foo\nidentityfile ~/.ssh/id_rsa\nidentityfile ~/.ssh/id_ed25519\npubkeyacceptedalgorithms ssh-ed25519,ecdsa-sha2-nistp384,rsa-sha2-512\n"))
	if !reflect.DeepEqual(v.IdentityFiles, []string{"~/.ssh/id_rsa", "~/.ssh/id_ed25519"}) {
		t.Fatalf("identities=%q", v.IdentityFiles)
	}
	if !reflect.DeepEqual(v.PKA, []string{"ssh-ed25519", "ecdsa-sha2-nistp384", "rsa-sha2-512"}) {
		t.Fatalf("pka=%q", v.PKA)
	}
	got := ParseList([]byte("ssh-ed25519\n\nssh-rsa \r\n"))
	if !reflect.DeepEqual(got, []string{"ssh-ed25519", "ssh-rsa"}) {
		t.Fatalf("list=%q", got)
	}
}

func TestParseConfigViewLegacyPKA(t *testing.T) {
	v := ParseConfigView([]byte("pubkeyacceptedkeytypes ssh-ed25519,ssh-rsa,rsa-sha2-512\n"))
	if !v.LegacyPKA || len(v.PKA) != 3 || v.PKA[1] != "ssh-rsa" {
		t.Fatalf("legacy view=%+v", v)
	}
	v2 := ParseConfigView([]byte("pubkeyacceptedalgorithms ssh-ed25519,rsa-sha2-512\n"))
	if v2.LegacyPKA {
		t.Fatalf("modern view marked legacy: %+v", v2)
	}
}

func TestNormalizeFingerprint(t *testing.T) {
	for _, in := range []string{"SHA256:abc+/def123", "abc+/def123=", " SHA256:abc+/def123== "} {
		if got := NormalizeFingerprint(in); got != "SHA256:abc+/def123" {
			t.Errorf("Normalize(%q)=%q", in, got)
		}
	}
	for _, in := range []string{"", "MD5:aa:bb", "SHA256:bad fp", "SHA256:"} {
		if got := NormalizeFingerprint(in); got != "" {
			t.Errorf("Normalize(%q)=%q want empty", in, got)
		}
	}
}

func FuzzParseDebugLog(f *testing.F) {
	f.Add([]byte(sampleLog))
	f.Add([]byte("debug1: Server accepts key: /k RSA SHA256:abc\nAuthenticated to h\nsigning using rsa-sha2-512\n"))
	f.Add([]byte("debug2: server-sig-algs=<a,b,c>\n\x00\xff"))
	f.Fuzz(func(t *testing.T, data []byte) {
		info := ParseDebugLog(data)
		if info.Fingerprint != "" {
			if NormalizeFingerprint(info.Fingerprint) != info.Fingerprint {
				t.Fatalf("non-normalized fingerprint %q", info.Fingerprint)
			}
		}
		_ = Sanitize(string(data))
		_ = ShortError(data)
		_ = ParseConfigView(data)
		_ = ParseList(data)
		for _, alg := range info.SigAlgs {
			if strings.ContainsAny(alg, "\r\n\x00") {
				t.Fatalf("control character in parsed alg %q", alg)
			}
		}
	})
}

func TestSanitizeAndShortError(t *testing.T) {
	in := "hei\x1b[31m\x07\r\nbidi\u202e og\x00slutt"
	got := Sanitize(in)
	for _, bad := range []string{"\x1b", "\x07", "\r", "\n", "\x00", "\u202e"} {
		if strings.Contains(got, bad) {
			t.Errorf("Sanitize left %q in %q", bad, got)
		}
	}
	for _, r := range got {
		if r < 0x20 || r == 0x7f {
			t.Errorf("control %U left", r)
		}
	}
	msg := ShortError([]byte("debug1: foo\nHost key verification failed.\r\nmore\n"))
	if msg != "Host key verification failed." {
		t.Fatalf("ShortError=%q", msg)
	}
	if got := ShortError([]byte("debug1: x\nplain line\x1b\n")); strings.ContainsRune(got, 0x1b) {
		t.Fatalf("ShortError leaked control: %q", got)
	}
	if got := Sanitize(strings.Repeat("a", 1000)); len(got) > 510 {
		t.Fatalf("Sanitize did not truncate: %d", len(got))
	}
}
