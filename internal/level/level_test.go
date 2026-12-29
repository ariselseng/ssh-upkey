package level

import "testing"

func TestLadder(t *testing.T) {
	gotTargets := Targets()
	want := []struct {
		keyType, sig, keygen string
		bits                 int
		display              string
	}{
		{"ssh-mldsa87-p384", "ssh-mldsa87-p384", "mldsa87-p384", 0, "mldsa87-p384"},
		{"ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519", "mldsa44-ed25519", 0, "mldsa44-ed25519"},
		{"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384", "ecdsa", 384, "ecdsa-p384"},
		{"ssh-rsa", "rsa-sha2-512", "rsa", 4096, "rsa-4096"},
	}
	if len(gotTargets) != len(want) {
		t.Fatalf("len(Targets())=%d", len(gotTargets))
	}
	for i, w := range want {
		got := gotTargets[i]
		if got.KeyType != w.keyType || got.SigAlg != w.sig || got.KeygenType != w.keygen || got.KeygenBits != w.bits || got.Display != w.display {
			t.Errorf("Targets[%d]=%+v, want %+v", i, got, w)
		}
		if i > 0 && gotTargets[i-1].Rank <= got.Rank {
			t.Errorf("rank not strictly decreasing at %d", i)
		}
	}
}

func TestRankAndDisplay(t *testing.T) {
	cases := []struct {
		kt, sig string
		bits    int
		want    string
		rank    int
	}{
		{"ssh-mldsa87-p384", "ssh-mldsa87-p384", 0, "mldsa87-p384", RankMLDSA87P384},
		{"ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519", 0, "mldsa44-ed25519", RankMLDSA44Ed25519},
		{"ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521", 0, "ecdsa-p521", RankECDSAP521},
		{"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384", 0, "ecdsa-p384", RankECDSAP384},
		{"ssh-rsa", "rsa-sha2-512", 4096, "rsa-4096", RankRSA4096SHA512},
		{"ssh-rsa", "rsa-sha2-256", 4096, "rsa-4096", RankRSA4096WeakSig},
		{"ssh-rsa", "rsa-sha2-512", 2048, "rsa-2048", 14},
		{"ssh-ed25519", "ssh-ed25519", 0, "ed25519", RankSSHEd25519},
		{"ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256", 0, "ecdsa-p256", RankECDSAP256},
		{"ssh-dss", "ssh-dss", 0, "dsa", RankDSA},
	}
	for _, c := range cases {
		if got := DisplayName(c.kt, c.bits, c.sig); got != c.want {
			t.Errorf("DisplayName(%q,%d,%q)=%q, want %q", c.kt, c.bits, c.sig, got, c.want)
		}
		if got := Rank(c.kt, c.bits, c.sig); got != c.rank {
			t.Errorf("Rank(%q,%d,%q)=%d, want %d", c.kt, c.bits, c.sig, got, c.rank)
		}
	}
	// Ordering checks from the specification.
	if !(Rank("ssh-rsa", 4096, "rsa-sha2-512") > Rank("ssh-ed25519", 0, "") &&
		Rank("ssh-ed25519", 0, "") > Rank("ecdsa-sha2-nistp256", 0, "") &&
		Rank("ecdsa-sha2-nistp256", 0, "") > Rank("ssh-rsa", 2048, "rsa-sha2-512") &&
		Rank("ssh-rsa", 2048, "rsa-sha2-512") > Rank("ssh-dss", 0, "")) {
		t.Fatal("key ranking order is wrong")
	}
	if !(Rank("ecdsa-sha2-nistp521", 0, "") > Rank("ecdsa-sha2-nistp384", 0, "") &&
		Rank("ecdsa-sha2-nistp384", 0, "") > Rank("ssh-rsa", 4096, "rsa-sha2-512")) {
		t.Fatal("P-521/P-384 ordering is wrong")
	}
}

func TestSupportedCurrentKeyType(t *testing.T) {
	for _, kt := range []string{
		"ssh-mldsa87-p384", "ssh-mldsa44-ed25519", "ecdsa-sha2-nistp521",
		"ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256", "ssh-ed25519",
		"ssh-rsa", "ssh-dss",
	} {
		if !SupportedCurrentKeyType(kt) {
			t.Errorf("SupportedCurrentKeyType(%q)=false", kt)
		}
	}
	for _, kt := range []string{
		"", "ssh-ed448", "ssh-xmss@example.com",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com",
		"sk-ecdsa-sha2-nistp384@openssh.com",
	} {
		if SupportedCurrentKeyType(kt) {
			t.Errorf("SupportedCurrentKeyType(%q)=true, want skip", kt)
		}
	}
}

func TestTargetsReturnsCopy(t *testing.T) {
	a := Targets()
	a[0].KeyType = "mutated"
	if got := Targets()[0].KeyType; got != "ssh-mldsa87-p384" {
		t.Fatalf("Targets table was mutated through returned slice: %q", got)
	}
}

func TestKeyFileBase(t *testing.T) {
	cases := map[string]string{
		"ssh-ed25519":         "id_ed25519",
		"ssh-rsa":             "id_rsa",
		"ecdsa-sha2-nistp384": "id_ecdsa",
		"ssh-mldsa44-ed25519": "id_mldsa44_ed25519",
		"ssh-mldsa87-p384":    "id_mldsa87_p384",
		"ssh-dss":             "id_dsa",
		"unknown-type":        "id_key",
	}
	for kt, want := range cases {
		if got := KeyFileBase(kt); got != want {
			t.Errorf("KeyFileBase(%q)=%q want %q", kt, got, want)
		}
	}
}

func TestDefaultKeyFileBase(t *testing.T) {
	wantFor := map[string]string{
		"ssh-mldsa87-p384":    "id_mldsa87_p384",
		"ssh-mldsa44-ed25519": "id_mldsa44_ed25519",
		"ecdsa-sha2-nistp384": "id_ecdsa",
		"ssh-rsa":             "id_rsa",
	}
	for _, tgt := range Targets() {
		if got := DefaultFileBase(tgt); got != wantFor[tgt.KeyType] {
			t.Errorf("DefaultFileBase(%s)=%q want %q", tgt.KeyType, got, wantFor[tgt.KeyType])
		}
		if !IsDefaultKeyFileBase(wantFor[tgt.KeyType]) {
			t.Errorf("IsDefaultKeyFileBase(%q)=false", wantFor[tgt.KeyType])
		}
	}
	for _, base := range []string{"id_rsa", "id_ecdsa", "id_ed25519", "id_mldsa44_ed25519", "id_mldsa87_p384", "id_dsa", "id_ed25519_sk"} {
		if !IsDefaultKeyFileBase(base) {
			t.Errorf("IsDefaultKeyFileBase(%q)=false", base)
		}
	}
	for _, base := range []string{"laptop_server", "id_rsa_4096", "id_ed25519_ecdsa-p384", ""} {
		if IsDefaultKeyFileBase(base) {
			t.Errorf("IsDefaultKeyFileBase(%q)=true", base)
		}
	}
}

func TestAlternateDefaultFileBase(t *testing.T) {
	if got := AlternateDefaultFileBase(targets[2]); got != "id_ecdsa_p384" {
		t.Errorf("alternate P-384=%q", got)
	}
	if got := AlternateDefaultFileBase(targets[3]); got != "id_rsa_4096" {
		t.Errorf("alternate RSA=%q", got)
	}
	for _, i := range []int{0, 1} {
		if got := AlternateDefaultFileBase(targets[i]); got != "" {
			t.Errorf("unexpected alternate for %s: %q", targets[i].KeyType, got)
		}
	}
}
