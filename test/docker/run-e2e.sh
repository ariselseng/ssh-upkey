#!/bin/bash
# End-to-end test run inside the fixture container. Runs as root, starts four
# real sshd versions plus a no-shell sshd, and drives ssh-upkey as the
# unprivileged "local" user.
set -euo pipefail

BIN=${1:-/test/ssh-upkey}
CLIENT_PATH="/opt/ssh/10.7p1/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
OLD=9.6p1
P102=10.2p1
P106=10.6p1
P107=10.7p1
PORTS="2201 2202 2203 2204 2205 2206"
SSHD_DIR=/test/sshd
KNOWN_BASE=$SSHD_DIR/known_hosts.base

log() { printf '\n=== %s ===\n' "$*"; }
dump_logs() {
  set +e
  for f in "$SSHD_DIR"/sshd-*.log; do
    [ -f "$f" ] || continue
    printf '\n--- %s (tail) ---\n' "$f" >&2
    tail -n 25 "$f" >&2
  done
}
fail() { printf 'FAIL: %s\n' "$*" >&2; dump_logs; exit 1; }
on_exit() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then dump_logs; fi
  cleanup
  exit "$rc"
}
trap on_exit EXIT
assert_contains() { case "$1" in *"$2"*) ;; *) fail "$3: expected to contain [$2], got [$1]";; esac; }
assert_not_contains() { case "$1" in *"$2"*) fail "$3: did not expect [$2] in [$1]";; *) ;; esac; }
assert_eq() { [ "$1" = "$2" ] || fail "$3: expected [$2], got [$1]"; }
assert_file() { [ -f "$1" ] || fail "missing file $1"; }
assert_no_file() { [ ! -e "$1" ] || fail "unexpected file $1"; }

cleanup() {
  set +e
  [ -n "${AGENT_PID:-}" ] && kill "$AGENT_PID" 2>/dev/null
  for f in /run/sshd-test-*.pid; do
    [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null
  done
  pkill -f '/opt/ssh/.*/sbin/sshd' 2>/dev/null
}
setup_sshd() {
  # Fedora's useradd locks the password ("!"), which sshd refuses even for
  # public-key auth. "*" disables password auth without locking the account.
  # Each sshd gets its own remote account/home so their authorized_keys files
  # stay independent, like four separate servers.
  for n in 1 2 3 4 5 6; do
    id "remote$n" >/dev/null 2>&1 || useradd -m -s /bin/sh "remote$n"
    usermod -p '*' "remote$n"
  done
  usermod -p '*' local
  # Login shell wrapper that runs the remote command under BusyBox ash with
  # BusyBox applets first in PATH (not just BusyBox ash with GNU coreutils).
  if command -v busybox >/dev/null 2>&1; then
    rm -rf /test/busybox-bin
    mkdir -p /test/busybox-bin
    for app in sh cat rm readlink dirname basename mktemp cp wc tr chmod mv; do
      ln -s "$(command -v busybox)" "/test/busybox-bin/$app"
    done
    bb=$(command -v busybox)
    printf '#!/bin/sh\nexec /usr/bin/env PATH=/test/busybox-bin:/usr/bin:/bin %s sh "$@"\n' "$bb" > /usr/bin/busybox-sh
    chmod 0755 /usr/bin/busybox-sh
  fi
  mkdir -p "$SSHD_DIR" /run/sshd /var/empty
  chmod 0755 /var/empty /run/sshd
  chown root:root /var/empty /run/sshd
  /opt/ssh/$P107/bin/ssh-keygen -q -t ed25519 -N '' -C fixture-host -f "$SSHD_DIR/host_ed25519"
  # PerSourcePenalties exists in 10.x but not 9.6. Disable it in the fixture:
  # ssh-keyscan opens many pre-auth connections and would otherwise make the
  # test server reset later connections from 127.0.0.1.
  local p102extra="PerSourcePenalties no
MaxStartups 100:30:200"
  local p106extra="PerSourcePenalties no
MaxStartups 100:30:200"
  local p107extra="PerSourcePenalties no
MaxStartups 100:30:200"
  local pnoshellextra="PerSourcePenalties no
MaxStartups 100:30:200
ForceCommand /bin/false"
  # 10.7 server that only allows Ed25519 (the old key) and RSA/SHA-512 (the
  # target level), so the tool must land on RSA 4096.
  local prsaextra="PerSourcePenalties no
MaxStartups 100:30:200
PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-512"
  for spec in "2201:$OLD:remote1:" "2202:$P102:remote2:$p102extra" "2203:$P106:remote3:$p106extra" "2204:$P107:remote4:$p107extra" "2205:$P107:remote5:$pnoshellextra" "2206:$P107:remote6:$prsaextra"; do
    local port=${spec%%:*}; rest=${spec#*:}; ver=${rest%%:*}; rest=${rest#*:}; ruser=${rest%%:*}; extra=${rest#*:}
    cat > "$SSHD_DIR/sshd-$port.conf" <<EOF
Port $port
ListenAddress 127.0.0.1
HostKey $SSHD_DIR/host_ed25519
PidFile /run/sshd-test-$port.pid
AllowUsers $ruser
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AuthorizedKeysFile .ssh/authorized_keys
StrictModes yes
LogLevel VERBOSE
$extra
EOF
    "/opt/ssh/$ver/sbin/sshd" -D -e -f "$SSHD_DIR/sshd-$port.conf" >"$SSHD_DIR/sshd-$port.log" 2>&1 &
  done
  : > "$KNOWN_BASE"
  for p in $PORTS; do
    local ok=0
    for _ in $(seq 1 100); do
      if /opt/ssh/$P107/bin/ssh-keyscan -T 2 -p "$p" 127.0.0.1 2>/dev/null | grep -q ' ssh-ed25519 '; then ok=1; break; fi
      sleep 0.1
    done
    [ "$ok" = 1 ] || { cat "$SSHD_DIR"/sshd-*.log >&2 || true; fail "sshd on port $p did not start"; }
    /opt/ssh/$P107/bin/ssh-keyscan -T 2 -p "$p" 127.0.0.1 2>/dev/null | grep ' ssh-ed25519 ' >> "$KNOWN_BASE"
  done
}

as_local() { runuser -u local -- env HOME=/home/local PATH="$CLIENT_PATH" "$@"; }
# In the non-TTY container ssh-keygen reads the passphrase from stdin. Feed
# blank lines so new keys get an empty passphrase without hanging.
blanks() { local i; for i in $(seq 1 80); do printf '\n'; done; }
tool() { blanks | as_local "$BIN" --yes "$@"; }
tool_all_yes() { { printf 'y\n'; blanks; } | as_local "$BIN" "$@"; }
local_ssh() { as_local ssh "$@"; }
local_keygen() { as_local ssh-keygen "$@"; }

write_config() {
  mkdir -p /home/local/.ssh/conf.d
  cat > /home/local/.ssh/conf.d/included.conf <<'EOF'
Host h-old
  HostName 127.0.0.1
  Port 2201
  User remote1
  IdentityFile ~/.ssh/id_ed25519
Host h-102
  HostName 127.0.0.1
  Port 2202
  User remote2
  IdentityFile ~/.ssh/id_ed25519
EOF
  cat > /home/local/.ssh/config <<'EOF'
Include conf.d/included.conf
Host h-106
  HostName 127.0.0.1
  Port 2203
  User remote3
  IdentityFile ~/.ssh/id_ed25519
Host h-107
  HostName 127.0.0.1
  Port 2204
  User remote4
  IdentityFile ~/.ssh/id_ed25519
Host h-noshell
  HostName 127.0.0.1
  Port 2205
  User remote5
  IdentityFile ~/.ssh/id_ed25519
Host h-rsa
  HostName 127.0.0.1
  Port 2206
  User remote6
  IdentityFile ~/.ssh/id_ed25519
Host h-unknown
  HostName 127.0.0.1
  Port 2201
  HostKeyAlias unknown.invalid
  User remote1
  IdentityFile ~/.ssh/id_ed25519
EOF
  chown -R local:local /home/local/.ssh
}

# reset_all: fresh local+remote state, old ed25519 key, base config.
# Extra arguments are passed to ssh-keygen for the old key (default no passphrase).
reset_all() {
  set +e
  [ -n "${AGENT_PID:-}" ] && kill "$AGENT_PID" 2>/dev/null
  unset AGENT_PID SSH_AUTH_SOCK
  set -e
  rm -rf /home/local/.ssh
  mkdir -p /home/local/.ssh
  chown -R local:local /home/local
  chmod 700 /home/local /home/local/.ssh
  cp "$KNOWN_BASE" /home/local/.ssh/known_hosts
  chown local:local /home/local/.ssh/known_hosts
  chmod 600 /home/local/.ssh/known_hosts
  local_ssh_keygen_args=(-q -t ed25519 -N '' -C old-key -f /home/local/.ssh/id_ed25519)
  local_keygen "${local_ssh_keygen_args[@]}"
  for n in 1 2 3 4 5 6; do
    rm -rf "/home/remote$n/.ssh"
    mkdir -p "/home/remote$n/.ssh"
    chown -R "remote$n:remote$n" "/home/remote$n"
    chmod 700 "/home/remote$n" "/home/remote$n/.ssh"
    cp /home/local/.ssh/id_ed25519.pub "/home/remote$n/.ssh/authorized_keys"
    chown "remote$n:remote$n" "/home/remote$n/.ssh/authorized_keys"
    chmod 600 "/home/remote$n/.ssh/authorized_keys"
  done
  write_config
  chown -R local:local /home/local/.ssh
  cp /home/local/.ssh/config /test/config.base
}

pub_token() { cut -d' ' -f2 "$1"; }
file_has_pub() { [ -f "$1" ] && [ -f "$2" ] && grep -qF " $(pub_token "$2") " "$1"; }
auth_has_pub() { file_has_pub /home/remote/.ssh/authorized_keys "$1"; }
auth_has_old() { auth_has_pub /home/local/.ssh/id_ed25519.pub; }
auth_has_pub_n() { file_has_pub "/home/remote$1/.ssh/authorized_keys" "$2"; }
auth_has_old_n() { auth_has_pub_n "$1" /home/local/.ssh/id_ed25519.pub; }
config_has_managed_key() { grep -qF "$1" /home/local/.ssh/config; }
config_has_no_blocks() { ! grep -q '# ssh-upkey:begin' /home/local/.ssh/config; }
config_backups() { find /home/local/.ssh/upkey/backups -maxdepth 1 -type f -name 'config-*.bak' 2>/dev/null | sort; }
config_backup_count() { config_backups | wc -l | tr -d ' '; }
assert_config_is_base() {
  cmp -s /test/config.base /home/local/.ssh/config || fail "$1: ssh-config is not restored to its original content"
  config_has_no_blocks || fail "$1: managed block left in ssh-config"
}
backup_equals_base_exists() {
  local f found=0
  while IFS= read -r f; do
    if cmp -s "$f" /test/config.base; then found=1; break; fi
  done < <(config_backups)
  [ "$found" = 1 ]
}

# Test 1: levels chosen on each server, no-op rerun on the best.
test_levels() {
  log "levels: four sshd versions"
  reset_all
  local out
  out=$(tool h-old); assert_eq "$out" "h-old: ed25519 -> ecdsa-p384" "h-old output"
  assert_eq "$(config_backup_count)" "1" "config backup count after first patch"
  backup_equals_base_exists || fail "config backup does not match pre-patch ssh-config"
  config_has_managed_key "/home/local/.ssh/id_ecdsa" || fail "managed block missing in config after h-old"
  out=$(tool h-102); assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "h-102 output"
  out=$(tool h-106); assert_eq "$out" "h-106: ed25519 -> mldsa44-ed25519" "h-106 output"
  out=$(tool h-107); assert_eq "$out" "h-107: ed25519 -> mldsa87-p384" "h-107 output"
  auth_has_pub_n 1 /home/local/.ssh/id_ecdsa.pub || fail "P-384 missing on remote1"
  auth_has_pub_n 2 /home/local/.ssh/id_ecdsa.pub || fail "P-384 missing on remote2"
  auth_has_pub_n 3 /home/local/.ssh/id_mldsa44_ed25519.pub || fail "ML-DSA-44 missing on remote3"
  auth_has_pub_n 4 /home/local/.ssh/id_mldsa87_p384.pub || fail "ML-DSA-87 missing on remote4"
  for n in 1 2 3 4; do auth_has_old_n "$n" && fail "old key still present on remote$n"; done
  file_has_pub /home/remote5/.ssh/authorized_keys /home/local/.ssh/id_ed25519.pub || fail "unrelated remote5 was changed"
  file_has_pub /home/remote6/.ssh/authorized_keys /home/local/.ssh/id_ed25519.pub || fail "unrelated remote6 was changed"
  local_ssh h-old true || fail "normal ssh h-old failed"
  local_ssh h-102 true || fail "normal ssh h-102 failed"
  local_ssh h-106 true || fail "normal ssh h-106 failed"
  local_ssh h-107 true || fail "normal ssh h-107 failed"
  assert_eq "$(head -c 17 /home/local/.ssh/config)" "# ssh-upkey:begin" "managed block must be at the top of ssh-config"
  grep -qF 'IdentitiesOnly yes' /home/local/.ssh/config || fail "IdentitiesOnly missing from ssh-config"
  config_has_managed_key "/home/local/.ssh/id_mldsa87_p384" || fail "h-107 block missing in ssh-config"
  assert_eq "$(config_backup_count)" "4" "one config backup per patched host"
  assert_no_file /home/local/.ssh/upkey/keys
  backup_equals_base_exists || fail "no config backup matches the original ssh-config"
  # A second run is a no-op with no output and no file change.
  local before after
  before=$(sha256sum /home/remote4/.ssh/authorized_keys /home/local/.ssh/config; config_backup_count)
  out=$(tool h-107); assert_eq "$out" "" "no-op output"
  after=$(sha256sum /home/remote4/.ssh/authorized_keys /home/local/.ssh/config; config_backup_count)
  assert_eq "$before" "$after" "no-op changed files"
  # A P-384 host from an already P-384 current key also no-ops.
  out=$(tool h-old); assert_eq "$out" "" "P-384 no-op"
}

# Test 2: --all, Include, warning once, no-shell and unknown host skipped.
test_all() {
  log "--all with Include, warning, skips"
  reset_all
  local out rc
  set +e; out=$(tool_all_yes --all 2>/tmp/all.err); rc=$?; set -e
  if [ "$rc" != 0 ]; then printf 'OUT<%s>\nERR<%s>\n' "$out" "$(cat /tmp/all.err)" >&2; fi
  assert_eq "$rc" "0" "--all exit code"
  assert_contains "$out" "h-old" "--all list old"
  assert_contains "$out" "h-102" "--all list 102"
  assert_contains "$out" "h-106" "--all list 106"
  assert_contains "$out" "h-107" "--all list 107"
  assert_contains "$out" "h-rsa" "--all list rsa"
  assert_contains "$out" "h-old: ed25519 -> ecdsa-p384" "--all result old"
  assert_contains "$out" "h-102: ed25519 -> ecdsa-p384" "--all result 102"
  assert_contains "$out" "h-106: ed25519 -> mldsa44-ed25519" "--all result 106"
  assert_contains "$out" "h-107: ed25519 -> mldsa87-p384" "--all result 107"
  assert_contains "$out" "h-rsa: ed25519 -> rsa-4096" "--all result rsa"
  auth_has_pub_n 1 /home/local/.ssh/id_ecdsa.pub || fail "--all missing P-384 on remote1"
  auth_has_pub_n 2 /home/local/.ssh/id_ecdsa.pub || fail "--all missing P-384 on remote2"
  auth_has_pub_n 3 /home/local/.ssh/id_mldsa44_ed25519.pub || fail "--all missing PQ44 on remote3"
  auth_has_pub_n 4 /home/local/.ssh/id_mldsa87_p384.pub || fail "--all missing PQ87 on remote4"
  auth_has_pub_n 6 /home/local/.ssh/id_rsa.pub || fail "--all missing RSA4096 on remote6"
  for n in 1 2 3 4 6; do auth_has_old_n "$n" && fail "--all left old key on remote$n"; done
  file_has_pub /home/remote5/.ssh/authorized_keys /home/local/.ssh/id_ed25519.pub || fail "--all changed remote5"
  assert_contains "$out" "h-noshell: skipped" "--all skip no shell"
  assert_contains "$out" "h-unknown: skipped" "--all skip unknown"
  local n
  n=$(printf '%s\n' "$out" | grep -c 'Warning: other machines' || true)
  assert_eq "$n" "1" "warning count"
  config_has_managed_key "/home/local/.ssh/id_mldsa87_p384" || fail "h-107 block missing after --all"
  config_has_managed_key "/home/local/.ssh/id_ecdsa" || fail "P-384 block missing after --all"
  assert_eq "$(config_backup_count)" "5" "--all should back up ssh-config before each of the 5 patches"
  backup_equals_base_exists || fail "--all left no backup of the original ssh-config"
  # Declining confirmation -> no change.
  reset_all
  for n in 1 2 3 4 5 6; do cp "/home/remote$n/.ssh/authorized_keys" "/test/before.no.$n"; done
  out=$(printf 'n\n' | as_local "$BIN" --all); rc=$?
  assert_eq "$rc" "0" "--all no exit code"
  assert_contains "$out" "Cancelled" "--all cancel message"
  for n in 1 2 3 4 5 6; do
    cmp -s "/test/before.no.$n" "/home/remote$n/.ssh/authorized_keys" || fail "cancel changed remote$n file"
    auth_has_old_n "$n" || fail "cancel removed old key on remote$n"
  done
  # --keep-old has no warning and keeps old key.
  reset_all
  set +e; out=$(tool_all_yes --all --keep-old); rc=$?; set -e
  assert_eq "$rc" "0" "--all --keep-old exit code"
  assert_not_contains "$out" "Warning" "--all --keep-old warning"
  for n in 1 2 3 4 6; do auth_has_old_n "$n" || fail "--keep-old removed old key on remote$n"; done
}

# Test 3: --dry-run makes no changes anywhere.
test_dry_run() {
  log "--dry-run"
  reset_all
  for n in 1 2 3 4 5 6; do cp "/home/remote$n/.ssh/authorized_keys" "/test/dry.before.$n"; done
  local before after out
  before=$(find /home/local/.ssh -type f -printf '%P %s\n' | sort; sha256sum /home/remote{1,2,3,4,5,6}/.ssh/authorized_keys)
  out=$(tool --dry-run h-107); assert_contains "$out" "h-107: ed25519 -> mldsa87-p384 (dry-run)" "dry-run output"
  after=$(find /home/local/.ssh -type f -printf '%P %s\n' | sort; sha256sum /home/remote{1,2,3,4,5,6}/.ssh/authorized_keys)
  assert_eq "$before" "$after" "dry-run changed files"
  for n in 1 2 3 4 5 6; do cmp -s "/test/dry.before.$n" "/home/remote$n/.ssh/authorized_keys" || fail "dry-run changed remote$n file"; done
  assert_no_file /home/local/.ssh/upkey
  # --all --dry-run: no confirmation, no changes.
  out=$(tool --all --dry-run); assert_contains "$out" "h-107: ed25519 -> mldsa87-p384 (dry-run)" "dry-run all output"
  assert_not_contains "$out" "Fortsett" "dry-run all asked for confirmation"
  for n in 1 2 3 4 5 6; do cmp -s "/test/dry.before.$n" "/home/remote$n/.ssh/authorized_keys" || fail "dry-run --all changed remote$n file"; done
}

# Test 4: --keep-old and --rollback.
test_keep_old_and_rollback() {
  log "--keep-old and --rollback"
  reset_all
  cp /home/remote3/.ssh/authorized_keys /test/orig.auth
  local out
  out=$(tool --keep-old h-106); assert_eq "$out" "h-106: ed25519 -> mldsa44-ed25519" "keep-old output"
  auth_has_old_n 3 || fail "--keep-old removed old key"
  auth_has_pub_n 3 /home/local/.ssh/id_mldsa44_ed25519.pub || fail "keep-old new key missing"
  local_ssh h-106 true || fail "ssh after keep-old failed"
  out=$(tool --rollback --dry-run h-106); assert_contains "$out" "would restore backup" "rollback dry-run output"
  out=$(tool --rollback h-106); assert_contains "$out" "restored backup" "rollback output"
  cmp -s /test/orig.auth /home/remote3/.ssh/authorized_keys || fail "rollback did not restore authorized_keys"
  auth_has_old_n 3 || fail "rollback lost old key"
  local_ssh h-106 true || fail "ssh after rollback failed"
  assert_config_is_base "rollback"
  # Rollback again is harmless and does not create another config backup.
  local nbak
  nbak=$(config_backup_count)
  out=$(tool --rollback h-106); assert_contains "$out" "restored backup" "second rollback output"
  cmp -s /test/orig.auth /home/remote3/.ssh/authorized_keys || fail "second rollback changed authorized_keys"
  assert_config_is_base "second rollback"
  assert_eq "$(config_backup_count)" "$nbak" "idempotent rollback should not patch config or create backup"
  # Now upgrade again, then rollback after old was removed.
  out=$(tool h-106); assert_eq "$out" "h-106: ed25519 -> mldsa44-ed25519" "upgrade after rollback"
  out=$(tool --rollback h-106); assert_contains "$out" "restored backup" "rollback2 output"
  cmp -s /test/orig.auth /home/remote3/.ssh/authorized_keys || fail "rollback2 did not restore original"
  assert_config_is_base "rollback2"
  local_ssh h-106 true || fail "ssh after rollback2 failed"
}

# Test 5: options, multiple keys, missing trailing newline.
test_authkeys_options() {
  log "authorized_keys options, multiple keys, missing trailing newline"
  reset_all
  runuser -u local -- env HOME=/home/local PATH="$CLIENT_PATH" ssh-keygen -q -t ed25519 -N '' -C other-key -f /home/local/.ssh/other
  local other_pub old_pub
  other_pub=$(cat /home/local/.ssh/other.pub)
  old_pub=$(cat /home/local/.ssh/id_ed25519.pub)
  # One unrelated key followed by the old key line without a trailing newline.
  {
    printf '%s\n' "$other_pub"
    printf 'from="127.0.0.1",no-port-forwarding,no-agent-forwarding,no-X11-forwarding %s' "$old_pub"
  } > /home/remote2/.ssh/authorized_keys
  chown remote2:remote2 /home/remote2/.ssh/authorized_keys
  chmod 600 /home/remote2/.ssh/authorized_keys
  cp /home/remote2/.ssh/authorized_keys /test/options.before
  local out
  out=$(tool h-102); assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "options upgrade output"
  local auth=/home/remote2/.ssh/authorized_keys
  grep -qF "$(pub_token /home/local/.ssh/other.pub)" "$auth" || fail "other key was removed"
  local opts
  opts=$(grep -F "$(pub_token /home/local/.ssh/id_ecdsa.pub)" "$auth")
  assert_contains "$opts" 'from="127.0.0.1",no-port-forwarding,no-agent-forwarding,no-X11-forwarding ' "options not preserved"
  assert_not_contains "$opts" "$(pub_token /home/local/.ssh/id_ed25519.pub)" "old key still on new line"
  grep -qF "$(pub_token /home/local/.ssh/id_ed25519.pub)" "$auth" && fail "old key line not removed"
  # Final file ends with a newline.
  [ "$(tail -c1 "$auth" | wc -l)" = "1" ] || fail "authorized_keys lacks trailing newline"
  local_ssh h-102 true || fail "ssh after options upgrade failed"
  # A duplicate current blob is ambiguous: must fail without changes.
  reset_all
  {
    cat /home/local/.ssh/id_ed25519.pub
    cat /home/local/.ssh/id_ed25519.pub
  } > /home/remote2/.ssh/authorized_keys
  chown remote2:remote2 /home/remote2/.ssh/authorized_keys
  cp /home/remote2/.ssh/authorized_keys /test/dup.before
  set +e; out=$(tool h-102 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "duplicate old key should fail"
  assert_contains "$out" "2 lines" "duplicate message"
  cmp -s /test/dup.before /home/remote2/.ssh/authorized_keys || fail "duplicate case changed remote file"
  assert_config_is_base "duplicate old key"
}

# Test 6: key only in ssh-agent.
test_agent_only() {
  log "current key only in ssh-agent"
  reset_all
  eval "$(as_local ssh-agent -s)" >/dev/null
  AGENT_PID=$SSH_AGENT_PID
  export SSH_AUTH_SOCK
  as_local env SSH_AUTH_SOCK="$SSH_AUTH_SOCK" ssh-add /home/local/.ssh/id_ed25519 >/dev/null 2>&1
  # Remove private and public key files; rewrite config without IdentityFile.
  rm -f /home/local/.ssh/id_ed25519 /home/local/.ssh/id_ed25519.pub
  cat > /home/local/.ssh/config <<'EOF'
Host h-106
  HostName 127.0.0.1
  Port 2203
  User remote3
EOF
  chown local:local /home/local/.ssh/config
  local out
  out=$(as_local env SSH_AUTH_SOCK="$SSH_AUTH_SOCK" "$BIN" --yes h-106)
  assert_eq "$out" "h-106: ed25519 -> mldsa44-ed25519" "agent-only output"
  auth_has_pub_n 3 /home/local/.ssh/id_mldsa44_ed25519.pub || fail "agent-only new key missing"
  local_ssh_agent() { as_local env SSH_AUTH_SOCK="$SSH_AUTH_SOCK" ssh "$@"; }
  local_ssh_agent h-106 true || fail "ssh after agent-only upgrade failed"
  kill "$AGENT_PID" 2>/dev/null || true
  unset AGENT_PID SSH_AUTH_SOCK
}

# Test 7: pre-existing user ControlMaster survives and does not fool tests.
test_active_controlmaster() {
  log "active user ControlMaster"
  reset_all
  cat >> /home/local/.ssh/config <<'EOF'
Host h-106
  ControlMaster auto
  ControlPath ~/.ssh/user-mux-%r-%p
  ControlPersist yes
EOF
  chown local:local /home/local/.ssh/config
  local_ssh -MNf h-106
  local_ssh -O check h-106 >/dev/null 2>&1 || fail "user control master did not start"
  local out
  out=$(tool h-106); assert_eq "$out" "h-106: ed25519 -> mldsa44-ed25519" "active master output"
  auth_has_pub_n 3 /home/local/.ssh/id_mldsa44_ed25519.pub || fail "new key missing with active master"
  auth_has_old_n 3 && fail "old key still present with active master"
  # User master must still be alive.
  local_ssh -O check h-106 >/dev/null 2>&1 || fail "tool killed the user's ControlMaster"
  local_ssh -O exit h-106 >/dev/null 2>&1 || true
}

# Test 8: host key safety and argument validation.
test_safety() {
  log "host key safety, dash host, forced command"
  reset_all
  cp /home/local/.ssh/known_hosts /test/known.before
  local out rc
  set +e; out=$(tool h-unknown 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "unknown host should fail"
  assert_contains "$out" "skipped" "unknown host skip message"
  cmp -s /test/known.before /home/local/.ssh/known_hosts || fail "unknown host changed known_hosts"
  set +e; out=$(tool -- -bad 2>&1); rc=$?; set -e
  assert_eq "$rc" "2" "leading dash exit code"
  assert_contains "$out" "invalid host" "leading dash message"
  set +e; out=$(tool --rollback --keep-old h-106 2>&1); rc=$?; set -e
  assert_eq "$rc" "2" "rollback+keep-old exit code"
  assert_contains "$out" "cannot be combined" "rollback+keep-old message"
  # A key restricted by command= cannot run our shell helper: skip, no change.
  reset_all
  local old_pub
  old_pub=$(cat /home/local/.ssh/id_ed25519.pub)
  printf 'command="/bin/false" %s\n' "$old_pub" > /home/remote3/.ssh/authorized_keys
  chown remote3:remote3 /home/remote3/.ssh/authorized_keys
  cp /home/remote3/.ssh/authorized_keys /test/forced.before
  set +e; out=$(tool h-106 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "forced command should skip"
  assert_contains "$out" "skipped" "forced command skip message"
  cmp -s /test/forced.before /home/remote3/.ssh/authorized_keys || fail "forced command changed remote file"
}


setup_wrappers() {
  mkdir -p /test/wrappers
  cat > /test/wrappers/ssh <<'EOS'
#!/bin/bash
REAL=/opt/ssh/10.7p1/bin/ssh
WRAP=/home/local/wrap
if [ -n "${UPKEY_CONTROL_PERSIST_SECS:-}" ]; then
  args=()
  for a in "$@"; do
    if [ "$a" = "ControlPersist=60" ]; then
      a="ControlPersist=$UPKEY_CONTROL_PERSIST_SECS"
    fi
    args+=("$a")
  done
  set -- "${args[@]}"
fi
has_s=0; has_T=0; has_i=0; has_O=0; has_GQ=0; is_direct=0; is_helper=0; is_normal=0; is_keepalive=0
for a in "$@"; do
  case "$a" in
    -S) has_s=1 ;;
    -T) has_T=1 ;;
    -i) has_i=1 ;;
    -O) has_O=1 ;;
    -G|-Q) has_GQ=1 ;;
    LogLevel=ERROR) is_keepalive=1 ;;
  esac
done
case " $* " in *" PubkeyAcceptedAlgorithms="*) is_direct=1 ;; esac
if [ "$has_s" = 1 ] && [ "$has_T" = 1 ] && [ "$has_i" = 0 ] && [ "$is_keepalive" = 0 ]; then is_helper=1; fi
if [ "$has_T" = 1 ] && [ "$has_i" = 0 ] && [ "$has_s" = 0 ] && [ "$has_O" = 0 ] && [ "$has_GQ" = 0 ]; then is_normal=1; fi
next_count() {
  local f="$WRAP/$1.count" n
  n=$(cat "$f" 2>/dev/null || echo 0)
  n=$((n + 1))
  printf '%s\n' "$n" > "$f"
  printf '%s\n' "$n"
}
if [ "${UPKEY_EMULATE_OLD_QUERY:-0}" = 1 ]; then
  case " $* " in
    *" -Q PubkeyAcceptedAlgorithms "*)
      echo "Unsupported query" >&2
      exit 255
      ;;
    *" -Q key "*)
      "$REAL" "$@" | grep -v mldsa
      exit "${PIPESTATUS[0]}"
      ;;
    *" -Q sig "*)
      "$REAL" "$@" | grep -v mldsa
      exit "${PIPESTATUS[0]}"
      ;;
    *" -G "*)
      "$REAL" "$@" | sed -e 's/^pubkeyacceptedalgorithms /pubkeyacceptedkeytypes /' -e 's/ssh-mldsa[^,]*,//g'
      exit "${PIPESTATUS[0]}"
      ;;
  esac
fi
if [ "$is_normal" = 1 ] && [ -n "${UPKEY_INTERRUPT_NORMAL_NTH:-}" ]; then
  n=$(next_count normalint)
  if [ "$n" = "$UPKEY_INTERRUPT_NORMAL_NTH" ]; then
    kill -INT "$PPID" 2>/dev/null || true
    sleep 0.3
    echo "simulated interrupt" >&2
    exit 255
  fi
fi
if [ "$is_normal" = 1 ] && [ -n "${UPKEY_INTERRUPT_GROUP_NTH:-}" ]; then
  n=$(next_count normalgrp)
  if [ "$n" = "$UPKEY_INTERRUPT_GROUP_NTH" ]; then
    trap '' INT
    kill -INT -"$PPID" 2>/dev/null || kill -INT "$PPID" 2>/dev/null || true
    sleep 0.5
    echo "simulated process-group interrupt" >&2
    exit 255
  fi
fi
if [ "$is_normal" = 1 ] && [ -n "${UPKEY_HUP_GROUP_NTH:-}" ]; then
  n=$(next_count normalhup)
  if [ "$n" = "$UPKEY_HUP_GROUP_NTH" ]; then
    trap '' HUP
    kill -HUP -"$PPID" 2>/dev/null || kill -HUP "$PPID" 2>/dev/null || true
    sleep 0.5
    echo "simulated hangup" >&2
    exit 255
  fi
fi
if [ "$is_direct" = 1 ] && [ -n "${UPKEY_FAIL_DIRECT_TIMES:-}" ]; then
  n=$(next_count direct)
  if [ "$n" -le "$UPKEY_FAIL_DIRECT_TIMES" ]; then
    echo "simulated direct test failure" >&2
    exit 255
  fi
fi
if [ "$is_normal" = 1 ] && [ -n "${UPKEY_FAIL_NORMAL_NTH:-}" ]; then
  n=$(next_count normal)
  if [ "$n" = "$UPKEY_FAIL_NORMAL_NTH" ]; then
    echo "simulated normal test failure" >&2
    exit 255
  fi
fi
if [ "$is_helper" = 1 ] && [ -n "${UPKEY_FAIL_HELPER_NTH:-}" ]; then
  n=$(next_count helper)
  if [ "$n" = "$UPKEY_FAIL_HELPER_NTH" ]; then
    echo "simulated helper failure" >&2
    exit 255
  fi
fi
if [ "$is_direct" = 1 ] && [ "${UPKEY_MUTATE_CONFIG_ON_DIRECT:-0}" = 1 ]; then
  if ! grep -q '# external-change' /home/local/.ssh/config 2>/dev/null; then
    printf '\n# external-change\n' >> /home/local/.ssh/config
  fi
fi
if [ "${UPKEY_STRIP_SIGALGS:-0}" = 1 ]; then
  is_master=0
  for a in "$@"; do [ "$a" = "-M" ] && is_master=1; done
  if [ "$is_master" = 1 ]; then
    # Simulate an old server that does not send server-sig-algs.
    "$REAL" "$@" 2> >(sed -u '/server-sig-algs=/d' >&2)
    exit $?
  fi
fi
exec "$REAL" "$@"
EOS
  cat > /test/wrappers/ssh-keygen <<'EOS'
#!/bin/bash
if [ "${UPKEY_FAIL_KEYGEN:-0}" = 1 ]; then
  for a in "$@"; do
    if [ "$a" = "-t" ]; then
      echo "simulated keygen failure" >&2
      exit 1
    fi
  done
fi
exec /opt/ssh/10.7p1/bin/ssh-keygen "$@"
EOS
  chmod 0755 /test/wrappers/ssh /test/wrappers/ssh-keygen
}

reset_wrap() {
  rm -rf /home/local/wrap
  mkdir -p /home/local/wrap
  chown local:local /home/local/wrap
  chmod 700 /home/local/wrap
}

# Run the tool with wrapper binaries first in PATH. Extra arguments are env
# assignments followed by the binary and its arguments.
tool_wrap() { blanks | as_local env PATH="/test/wrappers:$CLIENT_PATH" "$@"; }

test_encrypted_agent_key() {
  log "passphrase-protected new key loaded into ssh-agent"
  reset_all
  eval "$(as_local ssh-agent -s)" >/dev/null
  AGENT_PID=$SSH_AGENT_PID
  local sock=$SSH_AUTH_SOCK
  local out rc
  # ssh-keygen reads passphrase twice, then ssh-add once (no TTY in container).
  set +e
  out=$(printf '\nsecret\nsecret\nsecret\n' | runuser -u local -- env HOME=/home/local PATH="$CLIENT_PATH" SSH_AUTH_SOCK="$sock" "$BIN" --yes h-102 2>/tmp/enc.err)
  rc=$?; set -e
  [ "$rc" = 0 ] || { cat /tmp/enc.err >&2; fail "encrypted 10.2 upgrade failed"; }
  assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "encrypted output"
  auth_has_pub_n 2 /home/local/.ssh/id_ecdsa.pub || fail "encrypted new key missing on remote"
  runuser -u local -- env HOME=/home/local PATH="$CLIENT_PATH" SSH_AUTH_SOCK="$sock" ssh-add -l | grep -q 'ECDSA' || fail "new key not loaded in agent"
  runuser -u local -- env HOME=/home/local PATH="$CLIENT_PATH" SSH_AUTH_SOCK="$sock" ssh h-102 true || fail "normal ssh with encrypted key in agent failed"
  kill "$AGENT_PID" 2>/dev/null || true
  unset AGENT_PID SSH_AUTH_SOCK
}

test_failures() {
  log "failure injection: at least one key always works"
  # 1. Key generation fails -> no remote/local config change, old key works.
  reset_all; reset_wrap
  for n in 1 2 3 4 5 6; do cp "/home/remote$n/.ssh/authorized_keys" "/test/f.orig.$n"; done
  local out rc
  set +e; out=$(tool_wrap UPKEY_FAIL_KEYGEN=1 "$BIN" --yes h-102 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "keygen failure should exit non-zero"
  cmp -s /test/f.orig.2 /home/remote2/.ssh/authorized_keys || fail "keygen failure changed remote"
  assert_config_is_base "keygen failure"
  local_ssh h-102 true || fail "old key broken after keygen failure"

  # 2. Backup creation fails (helper call 3) -> old key works, nothing changed.
  reset_all; reset_wrap
  for n in 1 2 3 4 5 6; do cp "/home/remote$n/.ssh/authorized_keys" "/test/f.orig.$n"; done
  set +e; out=$(tool_wrap UPKEY_FAIL_HELPER_NTH=3 "$BIN" --yes h-102 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "backup failure should exit non-zero"
  cmp -s /test/f.orig.2 /home/remote2/.ssh/authorized_keys || fail "backup failure changed remote"
  assert_config_is_base "failure case"
  local_ssh h-102 true || fail "old key broken after backup failure"

  # 3. Backup verification read fails (helper call 4) -> old key works.
  reset_all; reset_wrap
  for n in 1 2 3 4 5 6; do cp "/home/remote$n/.ssh/authorized_keys" "/test/f.orig.$n"; done
  set +e; out=$(tool_wrap UPKEY_FAIL_HELPER_NTH=4 "$BIN" --yes h-102 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "backup verify failure should exit non-zero"
  cmp -s /test/f.orig.2 /home/remote2/.ssh/authorized_keys || fail "backup verify failure changed remote"
  assert_config_is_base "failure case"
  local_ssh h-102 true || fail "old key broken after backup verify failure"

  # 4. Adding the new key fails (helper call 5) -> rollback, old key works.
  reset_all; reset_wrap
  for n in 1 2 3 4 5 6; do cp "/home/remote$n/.ssh/authorized_keys" "/test/f.orig.$n"; done
  set +e; out=$(tool_wrap UPKEY_FAIL_HELPER_NTH=5 "$BIN" --yes h-102 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "add failure should exit non-zero"
  cmp -s /test/f.orig.2 /home/remote2/.ssh/authorized_keys || fail "add failure changed remote"
  assert_config_is_base "failure case"
  local_ssh h-102 true || fail "old key broken after add failure"

  # 5. Direct test fails on the only level (10.2) -> new key removed, old works.
  reset_all; reset_wrap
  for n in 1 2 3 4 5 6; do cp "/home/remote$n/.ssh/authorized_keys" "/test/f.orig.$n"; done
  set +e; out=$(tool_wrap UPKEY_FAIL_DIRECT_TIMES=99 "$BIN" --yes h-102 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "direct failure should exit non-zero"
  cmp -s /test/f.orig.2 /home/remote2/.ssh/authorized_keys || fail "direct failure left new key behind"
  assert_config_is_base "failure case"
  local_ssh h-102 true || fail "old key broken after direct failure"

  # 6. Direct test fails once on 10.7 -> falls back to mldsa44, old removed.
  reset_all; reset_wrap
  for n in 1 2 3 4 5 6; do cp "/home/remote$n/.ssh/authorized_keys" "/test/f.orig.$n"; done
  set +e; out=$(tool_wrap UPKEY_FAIL_DIRECT_TIMES=1 "$BIN" --yes h-107 2>&1); rc=$?; set -e
  assert_eq "$rc" "0" "direct fallback exit code"
  assert_contains "$out" "h-107: ed25519 -> mldsa44-ed25519" "direct fallback output"
  auth_has_pub_n 4 /home/local/.ssh/id_mldsa44_ed25519.pub || fail "fallback key not on remote"
  auth_has_pub_n 4 /home/local/.ssh/id_mldsa87_p384.pub && fail "failed top key left on remote"
  assert_file /home/local/.ssh/id_mldsa87_p384
  assert_file /home/local/.ssh/id_mldsa87_p384.pub
  auth_has_old_n 4 && fail "old key left after fallback"
  local_ssh h-107 true || fail "ssh after direct fallback failed"

  # 7. First normal ssh test fails -> config and remote rolled back, old works.
  reset_all; reset_wrap
  for n in 1 2 3 4 5 6; do cp "/home/remote$n/.ssh/authorized_keys" "/test/f.orig.$n"; done
  set +e; out=$(tool_wrap UPKEY_FAIL_NORMAL_NTH=1 "$BIN" --yes h-102 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "normal test failure should exit non-zero"
  cmp -s /test/f.orig.2 /home/remote2/.ssh/authorized_keys || fail "normal test failure left remote changed"
  assert_config_is_base "failure case"
  local_ssh h-102 true || fail "old key broken after normal test failure"

  # 8. Test after old-key removal fails -> backup restored via ControlMaster.
  reset_all; reset_wrap
  for n in 1 2 3 4 5 6; do cp "/home/remote$n/.ssh/authorized_keys" "/test/f.orig.$n"; done
  set +e; out=$(tool_wrap UPKEY_FAIL_NORMAL_NTH=2 "$BIN" --yes h-102 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "final test failure should exit non-zero"
  cmp -s /test/f.orig.2 /home/remote2/.ssh/authorized_keys || fail "final test failure did not restore backup"
  assert_config_is_base "failure case"
  local_ssh h-102 true || fail "old key broken after final test failure"

  # 9. Removing old key fails (helper call 7) -> rollback, old works.
  reset_all; reset_wrap
  for n in 1 2 3 4 5 6; do cp "/home/remote$n/.ssh/authorized_keys" "/test/f.orig.$n"; done
  set +e; out=$(tool_wrap UPKEY_FAIL_HELPER_NTH=7 "$BIN" --yes h-102 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "removal failure should exit non-zero"
  cmp -s /test/f.orig.2 /home/remote2/.ssh/authorized_keys || fail "removal failure left remote changed"
  assert_config_is_base "failure case"
  local_ssh h-102 true || fail "old key broken after removal failure"

  # 10. Final test fails AND remote restore fails: local config must stay on
  # the new key (which is on the server), and --rollback must still work later.
  reset_all; reset_wrap
  cp /home/remote2/.ssh/authorized_keys /test/f.orig.2
  set +e; out=$(tool_wrap UPKEY_FAIL_NORMAL_NTH=2 UPKEY_FAIL_HELPER_NTH=9 "$BIN" --yes h-102 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "final test + remote restore failure should exit non-zero"
  config_has_managed_key "/home/local/.ssh/id_ecdsa" || fail "H1: local config was reverted despite failed remote restore"
  auth_has_pub_n 2 /home/local/.ssh/id_ecdsa.pub || fail "H1: new key missing on remote"
  auth_has_old_n 2 && fail "H1: expected old key to be removed in this scenario"
  local_ssh h-102 true || fail "H1: new key/config do not work after failed remote restore"
  out=$(tool --rollback h-102)
  assert_contains "$out" "restored backup" "H1 rollback output"
  cmp -s /test/f.orig.2 /home/remote2/.ssh/authorized_keys || fail "H1 rollback did not restore original authorized_keys"
  assert_config_is_base "H1 rollback"
  local_ssh h-102 true || fail "H1 old key broken after rollback"

  # 11. Ctrl-C during the final normal test: cleanup must use a fresh context
  # and the master lifeline, restoring old key and config.
  reset_all; reset_wrap
  cp /home/remote2/.ssh/authorized_keys /test/f.orig.2
  set +e; out=$(tool_wrap UPKEY_INTERRUPT_NORMAL_NTH=2 "$BIN" --yes h-102 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "interrupted final test should exit non-zero"
  cmp -s /test/f.orig.2 /home/remote2/.ssh/authorized_keys || fail "interrupt: backup was not restored after Ctrl-C"
  assert_config_is_base "interrupted final test"
  local_ssh h-102 true || fail "interrupt: old key broken after Ctrl-C cleanup"

  # 12. A clean failed second upgrade must not replace the last successful
  # rollback target (pending state must be cleared on clean abort).
  reset_all; reset_wrap
  cp /home/remote4/.ssh/authorized_keys /test/m4.original
  out=$(blanks | as_local env PATH="/opt/ssh/10.6p1/bin:$CLIENT_PATH" "$BIN" --yes h-107)
  assert_eq "$out" "h-107: ed25519 -> mldsa44-ed25519" "M4 first upgrade output"
  set +e; out=$(tool_wrap UPKEY_FAIL_DIRECT_TIMES=99 "$BIN" --yes h-107 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "M4 failed second upgrade should exit non-zero"
  auth_has_pub_n 4 /home/local/.ssh/id_mldsa44_ed25519.pub || fail "M4 first upgrade state was not restored"
  out=$(tool --rollback h-107)
  assert_contains "$out" "restored backup" "M4 rollback output"
  cmp -s /test/m4.original /home/remote4/.ssh/authorized_keys || fail "M4 rollback lost the last successful rollback target"
  assert_config_is_base "M4 rollback"
  local_ssh h-107 true || fail "M4 old key broken after rollback"

  # 13. --rollback where local config update fails after staging must keep the
  # new key working (both keys staged, config unchanged).
  reset_all; reset_wrap
  cp /home/remote2/.ssh/authorized_keys /test/m1.original
  out=$(tool h-102)
  assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "M1 upgrade output"
  cp /home/remote2/.ssh/authorized_keys /test/m1.upgraded
  chmod 500 /home/local/.ssh/upkey/backups
  set +e; out=$(tool --rollback h-102 2>&1); rc=$?; set -e
  chmod 700 /home/local/.ssh/upkey/backups
  [ "$rc" != 0 ] || fail "M1 rollback with unwritable backup dir should fail"
  config_has_managed_key "/home/local/.ssh/id_ecdsa" || fail "M1 rollback failure reverted local config"
  cmp -s /test/m1.upgraded /home/remote2/.ssh/authorized_keys || fail "M1 failed rollback did not restore pre-rollback authorized_keys"
  auth_has_old_n 2 && fail "M1 failed rollback left the old key authorized"
  local_ssh h-102 true || fail "M1 new key/config stopped working after failed rollback"
  out=$(tool --rollback h-102)
  assert_contains "$out" "restored backup" "M1 retry rollback output"
  cmp -s /test/m1.original /home/remote2/.ssh/authorized_keys || fail "M1 retry did not restore original authorized_keys"
  assert_config_is_base "M1 retry rollback"
  local_ssh h-102 true || fail "M1 old key broken after successful retry"

  # 10. Backup creation fails by permissions (real filesystem failure).
  reset_all; reset_wrap
  cp /home/remote2/.ssh/authorized_keys /test/f.orig.2
  chmod 500 /home/remote2/.ssh
  set +e; out=$(tool h-102 2>&1); rc=$?; set -e
  chmod 700 /home/remote2/.ssh
  [ "$rc" != 0 ] || fail "read-only .ssh should fail"
  cmp -s /test/f.orig.2 /home/remote2/.ssh/authorized_keys || fail "read-only .ssh changed remote"
  assert_config_is_base "failure case"
  local_ssh h-102 true || fail "old key broken after read-only .ssh failure"
}

test_client_cap_and_missing_algs() {
  log "10.6 client cap and missing server-sig-algs"
  reset_all
  local out
  # A 10.6 client cannot generate or use mldsa87-p384; best common is mldsa44.
  out=$(blanks | as_local env PATH="/opt/ssh/10.6p1/bin:$CLIENT_PATH" "$BIN" --yes h-107)
  assert_eq "$out" "h-107: ed25519 -> mldsa44-ed25519" "10.6 client cap output"
  auth_has_pub_n 4 /home/local/.ssh/id_mldsa44_ed25519.pub || fail "10.6 cap key missing"
  auth_has_pub_n 4 /home/local/.ssh/id_mldsa87_p384.pub && fail "10.6 client used unsupported mldsa87"
  local_ssh h-107 true || fail "ssh after 10.6 client upgrade failed"

  # Without server-sig-algs the tool must probe levels in order. On 10.2 the
  # two PQ levels fail their direct tests and P-384 is chosen.
  reset_all; reset_wrap
  out=$(tool_wrap UPKEY_STRIP_SIGALGS=1 "$BIN" --yes h-102 2>/tmp/missing.err)
  assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "missing server-sig-algs output"
  auth_has_pub_n 2 /home/local/.ssh/id_ecdsa.pub || fail "missing-algs fallback key missing"
  auth_has_old_n 2 && fail "missing-algs left old key"
  local_ssh h-102 true || fail "ssh after missing-algs upgrade failed"
}

test_upgrade_two_steps_and_rollback() {
  log "second run after server upgrade goes up one level; rollback restores previous level"
  reset_all
  local out
  out=$(blanks | as_local env PATH="/opt/ssh/10.6p1/bin:$CLIENT_PATH" "$BIN" --yes h-107)
  assert_eq "$out" "h-107: ed25519 -> mldsa44-ed25519" "first step output"
  out=$(tool h-107)
  assert_eq "$out" "h-107: mldsa44-ed25519 -> mldsa87-p384" "second step output"
  auth_has_pub_n 4 /home/local/.ssh/id_mldsa87_p384.pub || fail "second step key missing"
  auth_has_pub_n 4 /home/local/.ssh/id_mldsa44_ed25519.pub && fail "previous level key not removed"
  auth_has_old_n 4 && fail "ed25519 still present after two steps"
  config_has_managed_key "/home/local/.ssh/id_mldsa87_p384" || fail "ssh-config not updated to mldsa87"
  config_has_managed_key "/home/local/.ssh/id_mldsa44_ed25519" && fail "old mldsa44 block left in ssh-config"
  local_ssh h-107 true || fail "ssh after second step failed"
  out=$(tool --rollback h-107)
  assert_contains "$out" "restored backup" "rollback after second step output"
  auth_has_pub_n 4 /home/local/.ssh/id_mldsa44_ed25519.pub || fail "rollback did not restore mldsa44 key"
  auth_has_pub_n 4 /home/local/.ssh/id_mldsa87_p384.pub && fail "rollback left mldsa87 key"
  config_has_managed_key "/home/local/.ssh/id_mldsa44_ed25519" || fail "rollback did not restore mldsa44 config block"
  config_has_managed_key "/home/local/.ssh/id_mldsa87_p384" && fail "rollback left mldsa87 block in ssh-config"
  local_ssh h-107 true || fail "ssh after nested rollback failed"
}

test_remote_symlink_and_metadata() {
  log "remote authorized_keys symlink and permissions are preserved"
  reset_all
  local dir=/home/remote2/.ssh
  mv "$dir/authorized_keys" "$dir/real_keys"
  ln -s real_keys "$dir/authorized_keys"
  chown -h remote2:remote2 "$dir/authorized_keys"
  chown remote2:remote2 "$dir/real_keys"
  chmod 640 "$dir/real_keys"
  cp "$dir/real_keys" /test/symlink.orig
  local out
  out=$(tool h-102)
  assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "symlink upgrade output"
  [ -L "$dir/authorized_keys" ] || fail "authorized_keys symlink was replaced"
  [ "$(readlink "$dir/authorized_keys")" = "real_keys" ] || fail "authorized_keys symlink target changed"
  grep -qF " $(pub_token /home/local/.ssh/id_ecdsa.pub) " "$dir/real_keys" || fail "new key missing in symlink target"
  grep -qF " $(pub_token /home/local/.ssh/id_ed25519.pub) " "$dir/real_keys" && fail "old key left in symlink target"
  assert_eq "$(stat -c %a "$dir/real_keys")" "640" "target mode not preserved"
  assert_eq "$(stat -c %U:%G "$dir/real_keys")" "remote2:remote2" "target owner not preserved"
  local_ssh h-102 true || fail "ssh after symlink upgrade failed"
}

test_remote_shells() {
  log "remote helpers under dash and BusyBox ash"
  local spec name shell out
  for spec in "dash:/usr/bin/dash" "busybox:/usr/bin/busybox-sh"; do
    name=${spec%%:*}; shell=${spec#*:}
    reset_all
    [ -x "$shell" ] || fail "missing $shell for $name test"
    usermod -s "$shell" remote2
    set +e; out=$(tool h-102 2>/tmp/shell.err); local rc=$?; set -e
    usermod -s /bin/sh remote2
    if [ "$rc" != 0 ]; then cat /tmp/shell.err >&2; fail "$name remote shell upgrade failed"; fi
    assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "$name shell output"
    auth_has_pub_n 2 /home/local/.ssh/id_ecdsa.pub || fail "$name shell key missing"
    auth_has_old_n 2 && fail "$name shell left old key"
    local_ssh h-102 true || fail "ssh after $name shell upgrade failed"
  done
}

test_all_continues_after_error() {
  log "--all continues after real error and exits 1"
  reset_all
  cp /home/remote1/.ssh/authorized_keys /test/allerr.orig1
  chmod 500 /home/remote1/.ssh
  local out rc
  set +e; out=$(tool_all_yes --all 2>&1); rc=$?; set -e
  chmod 700 /home/remote1/.ssh
  assert_eq "$rc" "1" "--all hard error exit code"
  assert_contains "$out" "h-old: error:" "--all reports failed host"
  assert_contains "$out" "h-102: ed25519 -> ecdsa-p384" "--all continued to h-102"
  assert_contains "$out" "h-106: ed25519 -> mldsa44-ed25519" "--all continued to h-106"
  assert_contains "$out" "h-107: ed25519 -> mldsa87-p384" "--all continued to h-107"
  assert_contains "$out" "h-rsa: ed25519 -> rsa-4096" "--all continued to h-rsa"
  cmp -s /test/allerr.orig1 /home/remote1/.ssh/authorized_keys || fail "--all failed host was modified"
  local_ssh h-old true || fail "old key for failed h-old broken"
  local_ssh h-107 true || fail "h-107 not working after partial --all"
}

test_editable_key_path() {
  log "proposed key path can be edited before anything is created"
  reset_all
  mkdir -p /home/local/.ssh/keys.d
  chown local:local /home/local/.ssh/keys.d
  local custom=/home/local/.ssh/keys.d/edited-p384
  local out
  out=$({ printf '%s\n' "$custom"; blanks; } | as_local "$BIN" --yes h-102)
  assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "edited path output"
  assert_file "$custom"
  assert_file "$custom.pub"
  auth_has_pub_n 2 "$custom.pub" || fail "edited-path key missing on remote"
  config_has_managed_key "$custom" || fail "config block does not use edited key path"
  assert_no_file /home/local/.ssh/id_ecdsa
  local_ssh h-102 true || fail "ssh after edited key path upgrade failed"
}

test_original_key_pattern() {
  log "new keys use the original key's directory and name pattern"
  reset_all
  mkdir -p /home/local/.ssh/keys.d
  mv /home/local/.ssh/id_ed25519 /home/local/.ssh/keys.d/laptop_h-102
  mv /home/local/.ssh/id_ed25519.pub /home/local/.ssh/keys.d/laptop_h-102.pub
  # Point only h-102 at the moved original key.
  cat > /home/local/.ssh/config <<'EOF'
Host h-102
  HostName 127.0.0.1
  Port 2202
  User remote2
  IdentityFile ~/.ssh/keys.d/laptop_h-102
EOF
  chown -R local:local /home/local/.ssh
  local out expected=/home/local/.ssh/keys.d/laptop_h-102_ecdsa-p384
  out=$(tool h-102)
  assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "custom original path output"
  assert_file "$expected"
  assert_file "$expected.pub"
  auth_has_pub_n 2 "$expected.pub" || fail "custom original path key missing on remote"
  config_has_managed_key "$expected" || fail "config block does not use original key pattern"
  assert_no_file /home/local/.ssh/upkey/keys
  local_ssh h-102 true || fail "ssh after custom original path upgrade failed"
}

test_user_at_host() {
  log "user@host destination gets a Match originalhost/user block"
  reset_all
  local out
  out=$(tool remote2@h-102)
  assert_eq "$out" "remote2@h-102: ed25519 -> ecdsa-p384" "user@host output"
  grep -qF 'Match originalhost h-102 user remote2' /home/local/.ssh/config || fail "user@host block did not use Match originalhost/user"
  config_has_managed_key "/home/local/.ssh/id_ecdsa" || fail "user@host key not in config"
  auth_has_pub_n 2 /home/local/.ssh/id_ecdsa.pub || fail "user@host key missing on remote"
  local_ssh remote2@h-102 true || fail "ssh user@host after upgrade failed"
  out=$(tool --rollback remote2@h-102)
  assert_contains "$out" "restored backup" "user@host rollback output"
  assert_config_is_base "user@host rollback"
  local_ssh remote2@h-102 true || fail "ssh user@host after rollback failed"
}

test_rollback_requires_key_in_backup() {
  log "rollback refuses a key that is not present in the backup"
  reset_all
  # No explicit IdentityFile: after the managed block is removed, ssh falls
  # back to default identities and would pick the new ~/.ssh/id_ecdsa.
  cat > /home/local/.ssh/config <<'EOF'
Host h-102
  HostName 127.0.0.1
  Port 2202
  User remote2
EOF
  chown local:local /home/local/.ssh/config
  cp /home/local/.ssh/config /test/config.base
  local out rc
  out=$(tool h-102); assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "upgrade before missing-old rollback"
  cp /home/remote2/.ssh/authorized_keys /test/rollback.pre
  mkdir -p /test/saved-old
  mv /home/local/.ssh/id_ed25519 /test/saved-old/id_ed25519
  mv /home/local/.ssh/id_ed25519.pub /test/saved-old/id_ed25519.pub
  set +e; out=$(tool --rollback h-102 2>&1); rc=$?; set -e
  [ "$rc" != 0 ] || fail "rollback with missing old key should fail"
  assert_contains "$out" "rollback test failed" "rollback post-write test failure"
  config_has_managed_key "/home/local/.ssh/id_ecdsa" || fail "failed rollback did not restore current managed config"
  auth_has_pub_n 2 /home/local/.ssh/id_ecdsa.pub || fail "failed rollback lost new key"
  cmp -s /test/rollback.pre /home/remote2/.ssh/authorized_keys || fail "failed rollback did not restore pre-rollback authorized_keys"
  file_has_pub /home/remote2/.ssh/authorized_keys /test/saved-old/id_ed25519.pub && fail "failed rollback left the old key authorized"
  local_ssh h-102 true || fail "current key stopped working after refused rollback"
  mv /test/saved-old/id_ed25519 /home/local/.ssh/id_ed25519
  mv /test/saved-old/id_ed25519.pub /home/local/.ssh/id_ed25519.pub
  chown local:local /home/local/.ssh/id_ed25519 /home/local/.ssh/id_ed25519.pub
  chmod 600 /home/local/.ssh/id_ed25519
  out=$(tool --rollback h-102)
  assert_contains "$out" "restored backup" "rollback retry after restoring old key"
  auth_has_old_n 2 || fail "rollback retry did not restore old key"
  auth_has_pub_n 2 /home/local/.ssh/id_ecdsa.pub && fail "rollback retry left new key behind"
  assert_config_is_base "rollback retry"
  local_ssh h-102 true || fail "old key broken after rollback retry"
}

test_rollback_preserves_later_changes() {
  log "rollback swaps only the managed line and preserves later authorized_keys changes"
  reset_all
  local_keygen -q -t ed25519 -N '' -C other -f /home/local/.ssh/other
  cat /home/local/.ssh/other.pub >> /home/remote2/.ssh/authorized_keys
  chown remote2:remote2 /home/remote2/.ssh/authorized_keys
  chmod 600 /home/remote2/.ssh/authorized_keys
  local out
  out=$(tool h-102); assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "upgrade before later changes"
  # After the upgrade: remove the unrelated original key and add a new later key.
  local_keygen -q -t ed25519 -N '' -C later -f /home/local/.ssh/later
  local auth=/home/remote2/.ssh/authorized_keys
  grep -vF "$(pub_token /home/local/.ssh/other.pub)" "$auth" > /test/auth.tmp || true
  cat /home/local/.ssh/later.pub >> /test/auth.tmp
  mv /test/auth.tmp "$auth"
  chown remote2:remote2 "$auth"
  chmod 600 "$auth"
  out=$(tool --rollback h-102)
  assert_contains "$out" "restored backup" "rollback with later changes"
  grep -qF "$(pub_token /home/local/.ssh/later.pub)" "$auth" || fail "rollback deleted a key added after the upgrade"
  grep -qF "$(pub_token /home/local/.ssh/id_ed25519.pub)" "$auth" || fail "rollback did not restore the old key"
  grep -qF "$(pub_token /home/local/.ssh/id_ecdsa.pub)" "$auth" && fail "rollback left the new key behind"
  grep -qF "$(pub_token /home/local/.ssh/other.pub)" "$auth" && fail "rollback resurrected a key removed after the upgrade"
  assert_config_is_base "rollback with later changes"
  local_ssh h-102 true || fail "ssh after rollback with later changes failed"
}

test_default_name_collision() {
  log "default key name collision proposes id_ecdsa_p384"
  reset_all
  as_local ssh-keygen -q -t ecdsa -b 256 -N '' -C existing-p256 -f /home/local/.ssh/id_ecdsa
  chown local:local /home/local/.ssh/id_ecdsa /home/local/.ssh/id_ecdsa.pub
  cp /home/local/.ssh/id_ecdsa.pub /test/existing-id_ecdsa.pub
  local out
  out=$(tool h-102)
  assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "collision upgrade output"
  assert_file /home/local/.ssh/id_ecdsa_p384
  assert_file /home/local/.ssh/id_ecdsa_p384.pub
  cmp -s /test/existing-id_ecdsa.pub /home/local/.ssh/id_ecdsa.pub || fail "existing P-256 id_ecdsa was overwritten"
  config_has_managed_key "/home/local/.ssh/id_ecdsa_p384" || fail "collision proposal not used in config"
  auth_has_pub_n 2 /home/local/.ssh/id_ecdsa_p384.pub || fail "collision key missing on remote"
  local_ssh h-102 true || fail "ssh after collision upgrade failed"
}

test_all_after_managed_block() {
  log "--all still follows Include below a managed Host * block"
  reset_all
  tool h-old >/dev/null
  local out
  out=$(tool --all --dry-run)
  assert_contains "$out" "h-102: ed25519 -> ecdsa-p384 (dry-run)" "--all lost Include hosts after managed block"
  assert_contains "$out" "h-106: ed25519 -> mldsa44-ed25519 (dry-run)" "--all lost direct hosts after managed block"
}

test_ctrl_c_process_group() {
  log "Ctrl-C sent to the whole foreground process group keeps the ControlMaster lifeline"
  reset_all; reset_wrap
  cp /home/remote2/.ssh/authorized_keys /test/groupint.orig
  local uid gid out rc
  uid=$(id -u local); gid=$(id -g local)
  set +e
  out=$(blanks | UPKEY_INTERRUPT_GROUP_NTH=2 setsid setpriv --reuid="$uid" --regid="$gid" --init-groups \
    env HOME=/home/local PATH="/test/wrappers:$CLIENT_PATH" "$BIN" --yes h-102 2>&1)
  rc=$?; set -e
  [ "$rc" != 0 ] || fail "process-group interrupt should fail the run"
  cmp -s /test/groupint.orig /home/remote2/.ssh/authorized_keys || fail "process-group Ctrl-C: backup was not restored"
  assert_config_is_base "process-group Ctrl-C"
  local_ssh h-102 true || fail "process-group Ctrl-C: old key broken"
}

test_sighup_process_group() {
  log "SIGHUP sent to the whole foreground process group cleans up and removes the master"
  reset_all; reset_wrap
  cp /home/remote2/.ssh/authorized_keys /test/hup.orig
  local uid gid out rc
  uid=$(id -u local); gid=$(id -g local)
  set +e
  out=$(blanks | UPKEY_HUP_GROUP_NTH=2 setsid setpriv --reuid="$uid" --regid="$gid" --init-groups \
    env HOME=/home/local PATH="/test/wrappers:$CLIENT_PATH" "$BIN" --yes h-102 2>&1)
  rc=$?; set -e
  [ "$rc" != 0 ] || fail "SIGHUP should fail the run"
  cmp -s /test/hup.orig /home/remote2/.ssh/authorized_keys || fail "SIGHUP: backup was not restored"
  assert_config_is_base "SIGHUP"
  local_ssh h-102 true || fail "SIGHUP: old key broken after cleanup"
  local gone=0 i
  for i in $(seq 1 50); do
    if ! pgrep -f 'ssh-upkey-ctl-' >/dev/null 2>&1; then gone=1; break; fi
    sleep 0.1
  done
  [ "$gone" = 1 ] || fail "SIGHUP: ControlMaster/keepalive still running after cleanup"
}

test_control_persist_prompt() {
  log "ControlPersist timer does not expire while waiting at the key-path prompt"
  reset_all; reset_wrap
  local fifo=/test/prompt.fifo out=/test/prompt.out
  rm -f "$fifo" "$out"
  mkfifo "$fifo"
  chmod 666 "$fifo"
  exec 9<>"$fifo"
  local uid gid
  uid=$(id -u local); gid=$(id -g local)
  setpriv --reuid="$uid" --regid="$gid" --init-groups \
    env HOME=/home/local PATH="/test/wrappers:$CLIENT_PATH" UPKEY_CONTROL_PERSIST_SECS=2 \
    "$BIN" --yes h-102 <&9 >"$out" 2>&1 &
  local pid=$! i
  for i in $(seq 1 100); do
    grep -q 'Key path for' "$out" 2>/dev/null && break
    sleep 0.1
  done
  grep -q 'Key path for' "$out" 2>/dev/null || { cat "$out" >&2; exec 9>&-; fail "key path prompt did not appear"; }
  sleep 4
  { printf '\n'; blanks; } >&9
  local rc=0
  wait "$pid" || rc=$?
  exec 9>&-
  [ "$rc" = 0 ] || { cat "$out" >&2; fail "upgrade failed after waiting longer than ControlPersist at prompt"; }
  grep -q 'h-102: ed25519 -> ecdsa-p384' "$out" || fail "unexpected prompt upgrade output"
  auth_has_pub_n 2 /home/local/.ssh/id_ecdsa.pub || fail "key missing after long prompt"
  local_ssh h-102 true || fail "ssh after long prompt upgrade failed"
}

test_control_persist_kill9() {
  log "kill -9 leaves no lingering master once ControlPersist expires"
  reset_all; reset_wrap
  cp /home/local/.ssh/config /test/kill9.base
  cp /home/remote2/.ssh/authorized_keys /test/kill9.orig
  local fifo=/test/kill9.fifo out=/test/kill9.out
  rm -f "$fifo" "$out"
  mkfifo "$fifo"
  chmod 666 "$fifo"
  exec 9<>"$fifo"
  local uid gid
  uid=$(id -u local); gid=$(id -g local)
  setpriv --reuid="$uid" --regid="$gid" --init-groups \
    env HOME=/home/local PATH="/test/wrappers:$CLIENT_PATH" UPKEY_CONTROL_PERSIST_SECS=2 \
    "$BIN" --yes h-102 <&9 >"$out" 2>&1 &
  local pid=$! i
  for i in $(seq 1 100); do
    grep -q 'Key path for' "$out" 2>/dev/null && break
    sleep 0.1
  done
  grep -q 'Key path for' "$out" 2>/dev/null || { cat "$out" >&2; exec 9>&-; fail "key path prompt did not appear"; }
  local pids
  pids=$(pgrep -f 'ssh-upkey-ctl-' || true)
  [ -n "$pids" ] || fail "no ControlMaster/keepalive processes found at prompt"
  kill -9 "$pid"
  wait "$pid" 2>/dev/null || true
  exec 9>&-
  local gone=0 p
  for i in $(seq 1 100); do
    gone=1
    for p in $pids; do
      if kill -0 "$p" 2>/dev/null; then gone=0; break; fi
    done
    [ "$gone" = 1 ] && break
    sleep 0.1
  done
  [ "$gone" = 1 ] || { pgrep -af 'ssh-upkey-ctl-' >&2 || true; fail "ControlMaster/keepalive survived kill -9 past ControlPersist"; }
  cmp -s /test/kill9.base /home/local/.ssh/config || fail "kill -9 before mutation changed config"
  cmp -s /test/kill9.orig /home/remote2/.ssh/authorized_keys || fail "kill -9 before mutation changed authorized_keys"
  local_ssh h-102 true || fail "old key broken after kill -9 cleanup"
}

test_change_confirmation_and_summary() {
  log "shows a short change summary and asks before changing anything"
  reset_all
  cp /home/remote2/.ssh/authorized_keys /test/confirm.orig
  local out rc
  set +e
  out=$(printf '\nn\n' | as_local "$BIN" h-102 2>/tmp/confirm.decline.err)
  rc=$?
  set -e
  assert_eq "$rc" "0" "declined confirmation exit code"
  assert_contains "$out" "Cancelled." "declined confirmation output"
  assert_contains "$(cat /tmp/confirm.decline.err)" "h-102: ed25519 -> ecdsa-p384" "confirmation summary"
  assert_contains "$(cat /tmp/confirm.decline.err)" "Proceed? [y/N]" "confirmation prompt"
  cmp -s /test/confirm.orig /home/remote2/.ssh/authorized_keys || fail "declined confirmation changed remote"
  assert_config_is_base "declined confirmation"
  assert_no_file /home/local/.ssh/id_ecdsa
  out=$({ printf '\ny\n'; blanks; } | as_local "$BIN" h-102 2>/tmp/confirm.accept.err)
  assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "accepted confirmation output"
  assert_contains "$(cat /tmp/confirm.accept.err)" "Proceed? [y/N]" "accepted confirmation prompt"
  auth_has_pub_n 2 /home/local/.ssh/id_ecdsa.pub || fail "accepted confirmation key missing"
  config_has_managed_key "/home/local/.ssh/id_ecdsa" || fail "accepted confirmation config missing"
  cp /home/remote2/.ssh/authorized_keys /test/confirm.upgraded
  cp /home/local/.ssh/config /test/confirm.upgraded.config
  out=$(printf 'n\n' | as_local "$BIN" --rollback h-102 2>/tmp/confirm.rollback.err)
  assert_contains "$out" "Cancelled." "declined rollback output"
  assert_contains "$(cat /tmp/confirm.rollback.err)" "restore backup" "rollback summary"
  cmp -s /test/confirm.upgraded /home/remote2/.ssh/authorized_keys || fail "declined rollback changed remote"
  cmp -s /test/confirm.upgraded.config /home/local/.ssh/config || fail "declined rollback changed config"
  out=$(printf 'y\n' | as_local "$BIN" --rollback h-102)
  assert_contains "$out" "restored backup" "accepted rollback output"
  assert_config_is_base "accepted rollback"
  local_ssh h-102 true || fail "rollback after confirmation failed"
}

test_kex_warning() {
  log "warns when key exchange is not post-quantum"
  reset_all
  cat >> /home/local/.ssh/config <<'EOF'
Host h-102
  KexAlgorithms curve25519-sha256
EOF
  chown local:local /home/local/.ssh/config
  local out err
  out=$(tool h-102 2>/tmp/kex.err)
  assert_eq "$out" "h-102: ed25519 -> ecdsa-p384" "kex warning upgrade output"
  err=$(cat /tmp/kex.err)
  assert_contains "$err" "not post-quantum" "non-PQ kex warning"
  assert_contains "$err" "sshpq" "non-PQ kex sshpq link"
  assert_contains "$err" "curve25519-sha256" "non-PQ kex algorithm"
  local_ssh h-102 true || fail "upgrade with non-PQ kex failed"
  reset_all
  out=$(tool h-107 2>/tmp/kex.pq.err)
  assert_eq "$out" "h-107: ed25519 -> mldsa87-p384" "PQ server upgrade output"
  assert_not_contains "$(cat /tmp/kex.pq.err)" "not post-quantum" "unexpected warning on PQ kex"
}

test_config_changed_refused() {
  log "refuses to write ssh-config if it changed while preparing"
  reset_all; reset_wrap
  cp /home/remote2/.ssh/authorized_keys /test/cfgchange.orig
  local out rc
  set +e
  out=$(tool_wrap UPKEY_MUTATE_CONFIG_ON_DIRECT=1 "$BIN" --yes h-102 2>&1); rc=$?
  set -e
  [ "$rc" != 0 ] || fail "changed config should abort upgrade"
  assert_contains "$out" "changed while preparing" "changed config error"
  cmp -s /test/cfgchange.orig /home/remote2/.ssh/authorized_keys || fail "changed config refusal did not roll back remote"
  grep -qF '# external-change' /home/local/.ssh/config || fail "changed config was overwritten"
  config_has_no_blocks || fail "managed block written despite changed config"
  local_ssh h-102 true || fail "old key broken after refused config write"
}

test_rsa_level() {
  log "RSA 4096 with rsa-sha2-512"
  reset_all
  local out info
  out=$(tool h-rsa)
  assert_eq "$out" "h-rsa: ed25519 -> rsa-4096" "RSA level output"
  auth_has_pub_n 6 /home/local/.ssh/id_rsa.pub || fail "RSA key missing on remote6"
  auth_has_old_n 6 && fail "RSA upgrade left old key"
  info=$(/opt/ssh/10.7p1/bin/ssh-keygen -lf /home/local/.ssh/id_rsa.pub)
  assert_contains "$info" "4096" "RSA key size"
  assert_contains "$info" "(RSA)" "RSA key type"
  config_has_managed_key "/home/local/.ssh/id_rsa" || fail "RSA block missing in ssh-config"
  local_ssh h-rsa true || fail "ssh after RSA upgrade failed"
  out=$(tool h-rsa)
  assert_eq "$out" "" "RSA no-op rerun"
}

test_old_client_fallback() {
  log "legacy client fallback without -Q PubkeyAcceptedAlgorithms / pubkeyacceptedkeytypes"
  reset_all; reset_wrap
  local out
  out=$(tool_wrap UPKEY_EMULATE_OLD_QUERY=1 "$BIN" --yes h-107)
  assert_eq "$out" "h-107: ed25519 -> ecdsa-p384" "legacy client fallback output"
  auth_has_pub_n 4 /home/local/.ssh/id_ecdsa.pub || fail "legacy fallback key missing"
  auth_has_old_n 4 && fail "legacy fallback left old key"
  local_ssh h-107 true || fail "ssh after legacy fallback failed"
}

setup_wrappers
setup_sshd
test_levels
test_encrypted_agent_key
test_failures
test_all
test_dry_run
test_keep_old_and_rollback
test_authkeys_options
test_agent_only
test_active_controlmaster
test_safety
test_client_cap_and_missing_algs
test_upgrade_two_steps_and_rollback
test_remote_symlink_and_metadata
test_remote_shells
test_user_at_host
test_rsa_level
test_old_client_fallback
test_all_continues_after_error
test_rollback_requires_key_in_backup
test_rollback_preserves_later_changes
test_default_name_collision
test_all_after_managed_block
test_ctrl_c_process_group
test_sighup_process_group
test_control_persist_prompt
test_control_persist_kill9
test_change_confirmation_and_summary
test_kex_warning
test_config_changed_refused
test_editable_key_path
test_original_key_pattern
log "ALL E2E TESTS PASSED"
