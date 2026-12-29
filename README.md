# ssh-upkey

[![CI](https://img.shields.io/github/actions/workflow/status/ariselseng/ssh-upkey/ci.yml?branch=main&label=CI)](https://github.com/ariselseng/ssh-upkey/actions/workflows/ci.yml?query=branch%3Amain)

**Replaces your SSH login keys with the strongest type each server supports: post-quantum where possible, P-384 where not.**

`ssh-upkey` replaces your SSH login key on a server with the strongest level
supported by both the client and the server, preferring post-quantum keys first
and falling back to P-384 or RSA 4096 where needed. It is not an advisory or
reporting tool: it performs the replacement and keeps at least one working key
available throughout the process.

```text
$ ssh-upkey server.example
server.example: ed25519 -> mldsa44-ed25519
```

## Levels

The level order is compiled into the binary and is never fetched from the
network. Sources: [OpenSSH 10.7 release notes](https://www.openssh.org/txt/release-10.7)
(2026-12-28), [OpenSSH 10.6 release notes](https://www.openssh.org/txt/release-10.6)
(2026-10-06), and `ssh-keygen(1)` from tag `V_10_7_P1`
(<https://raw.githubusercontent.com/openssh/openssh-portable/V_10_7_P1/ssh-keygen.1>).

| Level | Key type | `ssh-keygen` | Requires |
| ---: | --- | --- | --- |
| 1 | `ssh-mldsa87-p384` | `-t mldsa87-p384` | OpenSSH 10.7+ |
| 2 | `ssh-mldsa44-ed25519` | `-t mldsa44-ed25519` | OpenSSH 10.6+ |
| 3 | `ecdsa-sha2-nistp384` | `-t ecdsa -b 384` | ECDSA P-384 |
| 4 | `ssh-rsa` with `rsa-sha2-512` | `-t rsa -b 4096` | RSA 4096 + SHA-2/512 |

Below these are ranked `ed25519`, P-256, smaller RSA, and DSA. If the current
key is already equal to or better than the best common level, the tool does
nothing. It never downgrades. A new run after a server or client upgrade moves
one level up.

## Requirements

- **Build:** Go (latest stable). The binary uses only the standard library and
  is built with `CGO_ENABLED=0` for Linux and macOS on amd64/arm64.
- **Client:** the system's `ssh`, `ssh-keygen`, `ssh-add`, and `ssh -G` are used
  via `os/exec`. Your own `~/.ssh/config`, known hosts, and `ssh-agent` apply.
- **Levels 1 and 2:** the local OpenSSH client must support the key type. A 10.6
  client chooses `mldsa44-ed25519` against a 10.7 server, and moves up to
  `mldsa87-p384` only after the client is upgraded to 10.7.
- **Older clients:** OpenSSH before 8.5 lacks `ssh -Q PubkeyAcceptedAlgorithms`
  and `pubkeyacceptedalgorithms` in `ssh -G`. The tool falls back to `ssh -Q sig`
  and `pubkeyacceptedkeytypes` and can still choose P-384 or RSA 4096.
- **Server:** a regular POSIX-like shell (`sh`, `dash`, or BusyBox ash) and the
  standard `~/.ssh/authorized_keys`.
- **Passphrases:** new keys with a passphrase are loaded into `ssh-agent` so the
  `BatchMode=yes` test can use them. Without an agent, the key must have an
  empty passphrase.

## Build and install

```sh
make build                 # or: CGO_ENABLED=0 go build -trimpath -o ssh-upkey .
make cross                 # linux/darwin on amd64/arm64 into dist/
go install github.com/ariselseng/ssh-upkey@latest
sudo install -m 0755 ssh-upkey /usr/local/bin/ssh-upkey
```

Copy the binary into a directory in `PATH`. There is no configuration file or
service to install.

## Usage

```text
ssh-upkey <host>
ssh-upkey --all [flags]
ssh-upkey --rollback [--dry-run] <host>

--dry-run    show what would happen without changing anything
--keep-old   do not remove the old key from the server
--all        all concrete hosts in ~/.ssh/config (including Include)
--rollback   restore the latest backup for a host
--yes        do not ask for confirmation before changing keys
--version    show version
--help       show help
```

Examples:

```sh
ssh-upkey server.example          # upgrade one host
ssh-upkey --yes server.example    # skip the change confirmation
ssh-upkey --dry-run server.example
ssh-upkey --keep-old server.example
ssh-upkey --all                   # show hosts, warn once, ask once
ssh-upkey --all --dry-run         # no changes, no confirmation
ssh-upkey --rollback server.example
```

A successful upgrade prints one line:

```text
server.example: ed25519 -> mldsa44-ed25519
```

Before a single-host upgrade or rollback changes anything, it prints a short
summary (old and new key type, new key path, server and config paths) and asks
`Proceed? [y/N]`. `--yes` skips that confirmation for scripts.

`--all` prints the host list, warns once that other machines using the same old
key will lose access when it is removed, and asks for confirmation once. It
prints the per-host summary before each change without asking again. Hosts
without a shell (such as GitHub), unknown host keys, and ambiguous cases are
skipped with a short message. On a real failure `--all` continues with the next
host and exits with code 1.

Exit codes: `0` for success, no-op, or a declined confirmation; `1` for an error
or a skipped single host; `2` for invalid flags or arguments.

## What the tool does per host

1. Opens a dedicated ControlMaster with the currently working key and keeps it
   open as a lifeline until the whole upgrade is done. It authenticates in the
   foreground with `ssh -f` and then detaches the master into the background, so
   terminal Ctrl-C and SIGHUP (closing the terminal) reach only `ssh-upkey` and
   cleanup/rollback can still use the lifeline. The key-path prompt is also
   canceled by Ctrl-C or SIGHUP. The master uses `ControlPersist=60`, and a
   lightweight keepalive session prevents that timeout from expiring while the
   user is answering a prompt. If `ssh-upkey` is killed with `kill -9`, the
   keepalive session closes with it and the master exits after 60 seconds.
2. Reads `server-sig-algs`, the accepted key fingerprint, the signing
   algorithm, and the negotiated key exchange from `ssh -vvv`. If
   `server-sig-algs` is missing, levels are tried in order. If the key exchange
   does not use `mlkem` or `sntrup`, it prints a warning pointing to
   [sshpq](https://github.com/preslaviliev93/sshpq), because this tool upgrades
   login keys, not transport encryption.
3. Chooses the best common level from local support, the effective `ssh -G`
   policy, and the server's list. The key path is proposed interactively and
   can be edited before anything is created or changed:
   - If the original key uses an OpenSSH default name (`id_rsa`, `id_ecdsa`,
     `id_ed25519`, ...), the standard default name for the target algorithm in
     the same directory is proposed (`id_ecdsa`, `id_mldsa44_ed25519`,
     `id_mldsa87_p384`, `id_rsa`).
   - Otherwise the original path plus a level suffix is proposed—for example
     `~/.ssh/keys.d/laptop_server_ecdsa-p384` for an original
     `~/.ssh/keys.d/laptop_server`.
   - For an agent-only key with no `IdentityFile`, the proposal is the standard
     `~/.ssh/id_<target>` path.
   - If a proposed standard name is occupied by an incompatible key, a
     collision-friendly name is proposed instead: `id_ecdsa_p384` when
     `id_ecdsa` holds a P-256 key, or `id_rsa_4096` when `id_rsa` holds a
     different RSA key. Further collisions get a numeric suffix (`_2`, ...).
   Press Enter to accept the proposal or type another path. Before creating a
   key or changing anything, the tool prints the change summary and asks for
   confirmation unless `--yes` is given. The same derived key is reused for
   hosts whose accepted key comes from the same original path. If a key is
   missing, `ssh-keygen` runs interactively and asks for a passphrase. Existing
   local keys are never overwritten or deleted.
4. Backs up the remote `~/.ssh/authorized_keys` and appends the new key using
   the old line's raw options (`from=`, `command=`, quoting, etc.).
5. Tests in a completely new connection with `ControlPath=none`,
   `BatchMode=yes`, `IdentitiesOnly=yes`, `-i <new>`, and
   `PubkeyAcceptedAlgorithms=<algorithm>`. Both the exit code and fingerprint
   must match. On failure the new key is removed and the next level is tried.
6. First takes a byte-exact backup of `~/.ssh/config` in
   `~/.ssh/upkey/backups/config-<time>-<random>.bak`. It then patches
   `~/.ssh/config` directly: a marked `Host` block with `IdentityFile` and
   `IdentitiesOnly yes` is placed at the top so an old key in the agent is not
   chosen ahead of the new one. The block ends with `Host *` (no options) so the
   user's following top-level lines, such as `Include`, still apply to every
   host. Ordinary `ssh <host>` is then tested and must use the new fingerprint
   and the expected signing algorithm.
7. Removes the old line from `authorized_keys`, matched by the exact decoded key
   blob (unless `--keep-old` is used), and tests again. On failure, the backup is
   restored through the ControlMaster session from step 1 and the local config
   is rolled back.
8. Prints one line: `host: <old> -> <new>`.

## Security and files

All local and remote files are written atomically. Ownership, permissions, and
symlinks are preserved; a symlinked `authorized_keys` or `~/.ssh/config` is
updated through the link. Remote commands are fixed POSIX `sh` scripts with
positional arguments, everything single-quoted, and file contents passed over
stdin—never embedded in the command string. The scripts are tested under
`sh`/bash, `dash`, and BusyBox ash with BusyBox applets.

`StrictHostKeyChecking` is never disabled. The tool uses
`StrictHostKeyChecking=yes` and `UpdateHostKeys=no` on its own connections, so
unknown or changed hosts fail and are skipped without changing `known_hosts` or
asking a TOFU question. Private key material is never logged, and control
characters are sanitized before output.

`<host>` can be a concrete `Host` alias, a hostname, or `user@host`—for example
`ssh-upkey root@server`. Ports must come from `~/.ssh/config` or a Host alias;
`user@host:port` is not accepted. For `user@host` destinations the managed
config block uses `Match originalhost <host> user <user>` so separate accounts
on the same Host alias do not override each other. Hostnames must be concrete
and safe: no glob characters, control characters, shell/config metacharacters,
or a leading `-`. Top-level `Include` directives are followed; `Include` inside
a `Host` or `Match` block is conditional and is not used to collect hosts for
`--all`.

### Local files

- Generated keys and their `.pub` files are stored at the accepted (proposed or
  edited) path: standard `id_*` names for default-named originals, otherwise
  `<original key path>_<level>` next to the original. No keys are stored under
  `~/.ssh/upkey/`.
- `~/.ssh/upkey/state.json` – latest backup name, previous config block, and any
  `pending` state per host.
- `~/.ssh/upkey/lock` – advisory lock for mutating runs.
- `~/.ssh/upkey/backups/config-*.bak` – backup of `~/.ssh/config` taken before
  every patch. Backups have mode `0600`, are created with `O_EXCL`, and are
  never deleted or overwritten by the tool.
- `~/.ssh/config` – gets marked blocks at the top:

  ```sshconfig
  # ssh-upkey:begin <id>
  Host server.example
      IdentityFile /home/user/.ssh/keys.d/laptop_server_ecdsa-p384
      IdentitiesOnly yes
  Host *
  # ssh-upkey:end <id>
  ```

  For `user@host` targets the header is
  `Match originalhost <host> user <user>` instead of `Host server.example`.

### Files on the server

- `~/.ssh/authorized_keys` – updated atomically, preserving ownership, mode, and
  any symlink.
- `~/.ssh/authorized_keys.upkey-<time>-<random>.bak` – byte-exact backup of the
  original, mode `0600`. The backup is never overwritten and is kept.

### Failures, cancellation, and concurrency

- Mutations are serialized with `~/.ssh/upkey/lock`. A concurrent mutating run
  is rejected instead of being allowed to overwrite config or state.
  `--dry-run` takes no lock and writes nothing locally or remotely.
- Cleanup after an error, Ctrl-C, or SIGHUP uses a fresh timeout context and
  the ControlMaster lifeline, not the canceled request context.
- If `~/.ssh/config` changes while an upgrade is being prepared, the tool
  refuses to overwrite it and rolls back the remote change. If the remote
  `authorized_keys` no longer matches the original snapshot when the backup is
  verified, it refuses to modify it.
- Once the old key has been removed, local config is never rolled back to a key
  that is absent from the server. If remote restore fails, the new config and
  the new key stay active, and the backup is committed as `pending` so
  `--rollback` can be used when the connection works.
- A clean failed run keeps the previous successful rollback target. An
  interrupted or crashed run can be rolled back through the `pending` state.

## Rollback

`ssh-upkey --rollback <host>` restores the latest backup and the previous config
block, then tests with regular `ssh`. It prints a summary and asks for
confirmation first unless `--yes` or `--dry-run` is used. `--rollback` cannot be
combined with `--all` or `--keep-old` and requires a working connection with
the current configuration.

Rollback changes only the managed key line: it removes the new key line and
restores the old line with its original options, leaving every other line
untouched. Keys added to `authorized_keys` after the upgrade are preserved, and
keys removed after the upgrade are not resurrected.

For safety it first stages both keys temporarily in `authorized_keys`, rolls
back `~/.ssh/config`, then writes the swapped file and tests ordinary `ssh`
again. That final test must succeed with a key fingerprint present in the
backup. If any step fails, the current managed config and the exact
pre-rollback `authorized_keys` are restored, so the current key keeps working
and the temporarily staged old key is removed again instead of being left
authorized. If recovery itself fails, the error says that and the old key may
still be authorized. It restores the latest backup, not older history, and
refuses backups with no keys or with ambiguous legacy metadata.

## Limitations and assumptions

- Only the standard `~/.ssh/authorized_keys` is supported. Custom
  `AuthorizedKeysFile`, `AuthorizedKeysCommand`, certificate authentication, and
  forced `command=` keys are skipped without changes.
- Unknown or future key types and hardware-backed `sk-*` keys are skipped so the
  tool never risks downgrading or replacing a hardware key with a software key.
- If the current key blob appears on multiple lines in `authorized_keys`, the
  host is aborted without changes because the correct option set is ambiguous.
  Other keys are left untouched.
- If the new key already exists with identical options, it is reused. If it
  exists with different options or on multiple lines, the host is aborted
  without changes.
- `--dry-run` performs read-only connections only. If `server-sig-algs` is
  missing, it cannot always determine the final level without creating a key,
  and says so.
- If the current key is identical to the candidate key (typically RSA 4096 where
  the signing algorithm could not be read reliably), it is not "upgraded" by
  deleting and re-adding the same blob.
- All user-facing messages and documentation are in English; code identifiers
  and comments are English as well.

## Compatibility

The tool is tested against real OpenSSH servers from official source tarballs:

| Server | Client | Selected level |
| --- | --- | --- |
| OpenSSH 9.6p1 | 10.7 | `ecdsa-sha2-nistp384` |
| OpenSSH 10.2p1 | 10.7 | `ecdsa-sha2-nistp384` |
| OpenSSH 10.6p1 | 10.7 | `ssh-mldsa44-ed25519` |
| OpenSSH 10.7p1 | 10.7 | `ssh-mldsa87-p384` |
| OpenSSH 10.7p1 allowing only Ed25519 + `rsa-sha2-512` | 10.7 | `ssh-rsa` 4096 / `rsa-sha2-512` |

Additional tested combinations:

- A 10.6 client against a 10.7 server selects `mldsa44-ed25519`, not
  `mldsa87-p384`; after upgrading the client to 10.7, the next run moves up to
  `mldsa87-p384`.
- A client older than 8.5, without `ssh -Q PubkeyAcceptedAlgorithms` and
  `pubkeyacceptedalgorithms` in `ssh -G`, falls back to `ssh -Q sig` and
  `pubkeyacceptedkeytypes` and can still select P-384 or RSA 4096.
- A server that does not send `server-sig-algs` is handled by probing levels in
  order with real authentication tests.
- Remote scripts are tested under bash, `dash`, and BusyBox ash with BusyBox
  applets.
- On affected OpenSSH builds (observed on Fedora OpenSSH 10.6p1), setting
  `PubkeyAcceptedAlgorithms` can also replace the host-key algorithm list. If
  the forced-algorithm direct test fails with a host-key negotiation error, the
  tool retries without that option and strictly checks the signing algorithm
  from the verbose log instead. Host-key checking stays at
  `StrictHostKeyChecking=yes`.

Other SSH servers—such as Dropbear, TinySSH, Bitvise, or Windows OpenSSH
Server—are not tested. They can work if they use the standard
`~/.ssh/authorized_keys`, support public-key authentication with standard key
types, and provide a regular POSIX `sh` shell. Otherwise the host is skipped or
aborted safely without corrupting keys. Custom `AuthorizedKeysFile`,
`AuthorizedKeysCommand`, certificate authentication, forced `command=`, and
SFTP-only or restricted shells are not supported (see
[Limitations and assumptions](#limitations-and-assumptions)).

`--all` does not deduplicate aliases by target host. If two aliases in
`~/.ssh/config` point to the same account on the same server, the first upgrade
removes the shared old key and the second alias can then fail with
`Permission denied`. The first alias remains upgraded and working.

## Testing and development

```sh
go test ./...
go test -race -count=10 ./...
go vet ./...
staticcheck ./...
govulncheck ./...
make check                 # vet + staticcheck + govulncheck + race tests
make fuzz                  # 10 seconds per fuzz target
CONTAINER_ENGINE=podman ./test/run-docker.sh   # or CONTAINER_ENGINE=docker
```

The fuzz targets are `FuzzParse` (`authorized_keys`), `FuzzConfigLine`,
`FuzzUpkeyBlocks`, and `FuzzParseDebugLog`.

The unit tests in `internal/app` use a fake `remoteSession` and a fake
`Executor`, so the entire upgrade and rollback transaction—including fallback,
cancellation, failed remote restore, `pending` state, and partial rollback—runs
quickly with `go test ./...` without network access or containers.

The container fixture builds four real sshd versions from official source
tarballs—OpenSSH 9.6p1, 10.2p1, 10.6p1, and 10.7p1—plus a 10.7 client. It also
starts variants for no-shell/`ForceCommand` and a 10.7 server that only allows
Ed25519 and `rsa-sha2-512`. `test/docker/run-e2e.sh` covers, among other things:

- the right level against all four server versions, including the RSA 4096 level
- `--all` with `Include`, warning/confirmation, skipping no-shell and unknown
  hosts, and continuing with exit code 1 after a real failure
- all flags, `--dry-run` without changes, `--keep-old`, and `--rollback`
- `authorized_keys` options, multiple keys, and a missing trailing newline
- a key only in `ssh-agent`, a passphrase-protected key in the agent, and an
  active user ControlMaster
- failure injection after each step, Ctrl-C and SIGHUP during the final test,
  failed remote restore, partial rollback, preserving the previous rollback
  target, and removing a temporarily staged old key after a failed rollback
- ControlPersist staying alive past its timeout while a prompt is open, and
  cleaning up the detached master after `kill -9`
- that every `~/.ssh/config` patch backs up the config first and preserves the
  user's config
- change summaries and confirmation for upgrade and rollback, refusing to
  overwrite a config file that changed mid-run, and the non-PQ key-exchange
  warning
- a two-step upgrade, the 10.6 client level cap, missing `server-sig-algs`, and
  an emulated older client without `-Q PubkeyAcceptedAlgorithms`
- remote `authorized_keys` symlinks and permissions, and remote scripts under
  `dash` and BusyBox ash with BusyBox applets

## Related

ssh-upkey upgrades your *login keys*. To make sure the *key
exchange* is post-quantum too, see
[sshpq](https://github.com/preslaviliev93/sshpq).

## License

MIT, see [LICENSE](LICENSE). The flow is inspired by
[Remoty](https://github.com/Sniphs98/Remoty) (`keyUpgrade.ts`) and
[rossh](https://github.com/idsulik/rossh) (rotation, rollback, and resume).
No code was copied.
