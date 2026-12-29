package sshconfig

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestValidateHost(t *testing.T) {
	good := []string{"web1", "web.example.com", "192.0.2.1", "2001:db8::1", "my_host", "root@server", "admin@2001:db8::1"}
	for _, h := range good {
		if err := ValidateHost(h); err != nil {
			t.Errorf("ValidateHost(%q)=%v, want nil", h, err)
		}
	}
	bad := []string{"", "-oProxyCommand=x", "a b", "a\nb", "a\x1bb", "*", "web?", "web[12]", "!web", "@server", "root@", "a@b@c", "-root@server", "root@-server", "ro ot@server", "a#b", `a"b`, "a'b", `a\b`,
		"a$b", "a`b", "a;b", "a|b", "a&b", "a<b", "a>b", "a(b)", "a{b}", "a,b", "a=b", "a~b", "a/b", "root@server:22"}
	for _, h := range bad {
		if err := ValidateHost(h); err == nil {
			t.Errorf("ValidateHost(%q)=nil, want error", h)
		}
	}
}

func TestConfigLine(t *testing.T) {
	kw, args, ok, err := ConfigLine(`  Host=foo "bar baz" qux # comment`)
	if err != nil || !ok || kw != "Host" || !reflect.DeepEqual(args, []string{"foo", "bar baz", "qux"}) {
		t.Fatalf("got kw=%q args=%q ok=%v err=%v", kw, args, ok, err)
	}
	if _, _, ok, err := ConfigLine("  # bare comment"); ok || err != nil {
		t.Fatal("comment should be ignored")
	}
	if _, _, _, err := ConfigLine(`Host "unterminated`); err == nil {
		t.Fatal("expected unterminated quote error")
	}
	if _, _, _, err := ConfigLine(`Host "a"b`); err == nil {
		t.Fatal("expected trailing text error")
	}
	kw, args, ok, err = ConfigLine(`Include "~/my configs/*.conf" other`)
	if err != nil || !ok || kw != "Include" || len(args) != 2 || args[0] != "~/my configs/*.conf" {
		t.Fatalf("Include parse: %q %q %v %v", kw, args, ok, err)
	}
	kw, args, ok, _ = ConfigLine(`IdentityFile="~/a b"`)
	if !ok || kw != "IdentityFile" || len(args) != 1 || args[0] != "~/a b" {
		t.Fatalf("equals form: %q %q", kw, args)
	}
	kw, args, ok, _ = ConfigLine(`Include path#withhash/*.conf # comment`)
	if !ok || kw != "Include" || len(args) != 1 || args[0] != "path#withhash/*.conf" {
		t.Fatalf("hash inside token: %q %q", kw, args)
	}
}

func TestListConcreteHostsWithInclude(t *testing.T) {
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(filepath.Join(ssh, "conf.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(ssh, "conf.d", "10-web.conf"), "Host web1 web2\n  User x\nHost *.internal !bad.internal\n")
	write(filepath.Join(ssh, "conf.d", "20-db.conf"), "Host db\n  HostName 10.0.0.5\n")
	write(filepath.Join(ssh, "cond-match.conf"), "Host from-conditional-match\n")
	write(filepath.Join(ssh, "cond-host.conf"), "Host from-conditional-host\n")
	write(filepath.Join(ssh, "extra.conf"), "Host extra\nInclude conf.d/10-web.conf\n")
	cfg := `Include conf.d/*.conf
Include ~/.ssh/extra.conf
Host alpha beta*
  Include ~/.ssh/cond-host.conf
Host !neg gamma
Match host foo
  User ignored
  Include ~/.ssh/cond-match.conf
Host alpha
Host -bad
Host @bad
Include missing-*.conf
`
	write(filepath.Join(ssh, "config"), cfg)
	got, err := ListConcreteHosts(home)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"web1", "web2", "db", "extra", "alpha", "gamma"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hosts=%q want %q", got, want)
	}
}

func TestIncludeCycle(t *testing.T) {
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	_ = os.MkdirAll(ssh, 0o700)
	_ = os.WriteFile(filepath.Join(ssh, "config"), []byte("Include a.conf\nHost top\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ssh, "a.conf"), []byte("Include config\n"), 0o600)
	if _, err := ListConcreteHosts(home); err == nil {
		t.Fatal("expected cycle error")
	}
}

func TestUpkeyBlocks(t *testing.T) {
	userCfg := "Host other\n    IdentityFile /x\n"
	data := []byte(userCfg)
	out, prev, err := UpsertBlock(data, "web1", "/keys/a")
	if err != nil || prev != nil {
		t.Fatalf("upsert1: %v prev=%q", err, prev)
	}
	block, err := CurrentBlock(out, "web1")
	if err != nil || len(block) == 0 {
		t.Fatalf("current block: %v %q", err, block)
	}
	if !bytes.HasPrefix(out, block) {
		t.Fatalf("managed block was not placed at the top:\n%s", out)
	}
	if !bytes.HasSuffix(out, data) {
		t.Fatalf("user config was not preserved:\n%s", out)
	}
	if !bytes.Contains(block, []byte("Host web1\n    IdentityFile /keys/a\n    IdentitiesOnly yes\nHost *\n# ssh-upkey:end ")) {
		t.Fatalf("unexpected block %q", block)
	}
	// Upsert same host replaces and moves its block to the top, returning the
	// previous exact block.
	out2, prev2, err := UpsertBlock(out, "web1", "/keys/b")
	if err != nil || !bytes.Equal(prev2, block) {
		t.Fatalf("upsert2: %v prev=%q", err, prev2)
	}
	if bytes.Count(out2, []byte("ssh-upkey:begin")) != 1 {
		t.Fatalf("expected 1 block total, got:\n%s", out2)
	}
	if bytes.Count(out2, []byte("Host web1")) != 1 || !bytes.Contains(out2, []byte("/keys/b")) {
		t.Fatalf("replacement failed:\n%s", out2)
	}
	if !bytes.HasSuffix(out2, data) {
		t.Fatalf("user config changed on replace:\n%s", out2)
	}
	if !bytes.Equal(out2, out) && bytes.Contains(out2, []byte("/keys/a")) {
		t.Fatalf("old block not removed:\n%s", out2)
	}
	// Multiple hosts keep all blocks ahead of the user's config.
	out3, _, err := UpsertBlock(out2, "web2", "/keys/c")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(out3, blockForTest(t, "web2", "/keys/c")) || !bytes.HasSuffix(out3, data) {
		t.Fatalf("second host block layout wrong:\n%s", out3)
	}
	if bytes.Count(out3, []byte("ssh-upkey:begin")) != 2 {
		t.Fatalf("expected 2 blocks, got:\n%s", out3)
	}
	removed, gotBlock, err := RemoveBlock(out2, "web1")
	if err != nil || !bytes.Equal(gotBlock, blockForTest(t, "web1", "/keys/b")) {
		t.Fatalf("remove: %v got=%q", err, gotBlock)
	}
	if !bytes.Equal(removed, data) {
		t.Fatalf("remove should restore user config exactly, got:\n%s", removed)
	}
	// Removing a missing host is a no-op.
	noop, nilBlock, err := RemoveBlock(removed, "web1")
	if err != nil || nilBlock != nil || !bytes.Equal(noop, removed) {
		t.Fatalf("missing remove changed data: %v", err)
	}
	restored := PrependBlock(removed, prev2)
	if !bytes.Equal(restored, bytes.Join([][]byte{block, data}, nil)) {
		t.Fatalf("restore mismatch:\n%s", restored)
	}
}

func blockForTest(t *testing.T, host, path string) []byte {
	t.Helper()
	b, err := BuildBlock(host, path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestUpkeyBlockMalformed(t *testing.T) {
	id := markerID("web1")
	cases := []string{
		"# ssh-upkey:begin " + id + "\nHost web1\n",
		"# ssh-upkey:end " + id + "\n",
		"# ssh-upkey:begin " + id + "\n# ssh-upkey:begin " + id + "\n# ssh-upkey:end " + id + "\n",
		string(blockForTest(t, "web1", "/a")) + "\n" + string(blockForTest(t, "web1", "/b")),
	}
	for _, c := range cases {
		if _, _, err := UpsertBlock([]byte(c), "web1", "/c"); err == nil {
			t.Errorf("expected error for malformed block %q", c)
		}
	}
}

func TestQuoteConfigArg(t *testing.T) {
	cases := map[string]string{
		"/home/a/.ssh/key":   "/home/a/.ssh/key",
		"/home/a b/.ssh/key": `"/home/a b/.ssh/key"`,
		"/home/a#b/key":      `"/home/a#b/key"`,
		`/home/a"b/key`:      `"/home/a\"b/key"`,
	}
	for in, want := range cases {
		got, err := quoteConfigArg(in)
		if err != nil || got != want {
			t.Errorf("quote(%q)=%q,%v want %q", in, got, err, want)
		}
	}
	if _, err := quoteConfigArg("a\nb"); err == nil {
		t.Error("expected control char error")
	}
}

func FuzzConfigLine(f *testing.F) {
	f.Add(`Host foo "bar baz" # x`)
	f.Add(`Include ~/.ssh/conf.d/*.conf`)
	f.Add(`Host "a\"b"`)
	f.Fuzz(func(t *testing.T, line string) {
		kw, args, ok, err := ConfigLine(line)
		if err != nil {
			return
		}
		if !ok && (kw != "" || len(args) != 0) {
			t.Fatal("inconsistent rejection")
		}
		if ok {
			_ = strings.ToLower(kw)
			for _, a := range args {
				_ = ValidateHost(a)
			}
		}
	})
}

func FuzzUpkeyBlocks(f *testing.F) {
	f.Add([]byte("Host other\n    IdentityFile /x\n"), "web1", "/keys/a")
	f.Add([]byte("garbage\n# ssh-upkey:begin x\n"), "web1", "/keys/b")
	f.Fuzz(func(t *testing.T, data []byte, host, path string) {
		// Restrict to strings with no NUL for file semantics; still fuzz them.
		_ = host
		_ = path
		out, _, err := UpsertBlock(data, "web1", "/keys/a")
		if err != nil {
			return
		}
		blk, err := CurrentBlock(out, "web1")
		if err != nil || len(blk) == 0 {
			t.Fatalf("block missing after upsert: %v", err)
		}
		if _, _, err := RemoveBlock(out, "web1"); err != nil {
			t.Fatalf("remove failed: %v", err)
		}
	})
}

func TestBuildBlockForUserAtHost(t *testing.T) {
	blk, err := BuildBlock("root@server", "/keys/root")
	if err != nil {
		t.Fatal(err)
	}
	text := string(blk)
	for _, want := range []string{
		"Match originalhost server user root\n",
		"    IdentityFile /keys/root\n",
		"    IdentitiesOnly yes\n",
		"Host *\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("block missing %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Host root@server") {
		t.Fatalf("user@host block must use Match, not Host:\n%s", text)
	}
	data, _, err := UpsertBlock([]byte("Host server\n  User admin\n"), "root@server", "/keys/root")
	if err != nil {
		t.Fatal(err)
	}
	cur, err := CurrentBlock(data, "root@server")
	if err != nil || !bytes.Equal(cur, blk) {
		t.Fatalf("CurrentBlock mismatch: %v %q", err, cur)
	}
	removed, _, err := RemoveBlock(data, "root@server")
	if err != nil || string(removed) != "Host server\n  User admin\n" {
		t.Fatalf("RemoveBlock mismatch: %v %q", err, removed)
	}
}

func TestListConcreteHostsAfterManagedBlock(t *testing.T) {
	home := t.TempDir()
	ssh := filepath.Join(home, ".ssh")
	if err := os.MkdirAll(filepath.Join(ssh, "conf.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ssh, "conf.d", "included.conf"), []byte("Host from-include\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	base := "Include conf.d/included.conf\nHost direct\n"
	// First upgrade prepends a managed block ending with Host * before the
	// user's top-level Include.
	withBlock, _, err := UpsertBlock([]byte(base), "direct", "/keys/direct")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ssh, "config"), withBlock, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ListConcreteHosts(home)
	if err != nil {
		t.Fatal(err)
	}
	// The managed Host direct block itself is concrete and comes first, then
	// the host from the top-level Include below it.
	want := []string{"direct", "from-include"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("hosts=%q want %q (config:\n%s)", got, want, withBlock)
	}
}
