// Package level defines the fixed key-upgrade ladder compiled into ssh-upkey.
//
// Sources checked before implementation (2026-12-29):
//   - OpenSSH 10.7 release notes (released 2026-12-28):
//     https://www.openssh.org/txt/release-10.7
//     Adds ssh-mldsa87-p384 / ssh-mldsa87-p384-cert and prefers post-quantum
//     public-key signature algorithms by default.
//   - OpenSSH 10.6 release notes (released 2026-10-06):
//     https://www.openssh.org/txt/release-10.6
//     Enables ssh-mldsa44-ed25519 without the old @openssh.com suffix.
//   - ssh-keygen(1) from OpenSSH V_10_7_P1:
//     https://raw.githubusercontent.com/openssh/openssh-portable/V_10_7_P1/ssh-keygen.1
//     -t accepts mldsa87-p384 and mldsa44-ed25519; ecdsa with -b 384 is
//     ecdsa-sha2-nistp384; rsa with -b 4096 defaults to rsa-sha2-512.
//
// The ladder is deliberately compiled in and never fetched from the network.
package level

import "fmt"

// Target is one rung of the upgrade ladder. The slice order is best first.
type Target struct {
	// KeyType is the public-key blob type, e.g. ssh-mldsa44-ed25519.
	KeyType string
	// SigAlg is the public-key signature algorithm forced during tests and
	// matched against server-sig-algs and the local effective policy.
	SigAlg string
	// KeygenType and KeygenBits are the exact ssh-keygen -t / -b arguments.
	KeygenType string
	KeygenBits int
	// Display is the short name used in the one-line success report.
	Display string
	// Rank is the strength ordering used for "equal or better -> do nothing".
	Rank int
}

const (
	RankMLDSA87P384    = 100
	RankMLDSA44Ed25519 = 90
	RankECDSAP521      = 85
	RankECDSAP384      = 80
	RankRSA4096SHA512  = 70
	RankRSA4096WeakSig = 60
	RankSSHEd25519     = 40
	RankECDSAP256      = 30
	RankDSA            = 10
)

// targets holds the upgrade targets, best first. Indices 0..3 are the four
// upgrade targets named in the specification.
var targets = []Target{
	{
		KeyType:    "ssh-mldsa87-p384",
		SigAlg:     "ssh-mldsa87-p384",
		KeygenType: "mldsa87-p384",
		Display:    "mldsa87-p384",
		Rank:       RankMLDSA87P384,
	},
	{
		KeyType:    "ssh-mldsa44-ed25519",
		SigAlg:     "ssh-mldsa44-ed25519",
		KeygenType: "mldsa44-ed25519",
		Display:    "mldsa44-ed25519",
		Rank:       RankMLDSA44Ed25519,
	},
	{
		KeyType:    "ecdsa-sha2-nistp384",
		SigAlg:     "ecdsa-sha2-nistp384",
		KeygenType: "ecdsa",
		KeygenBits: 384,
		Display:    "ecdsa-p384",
		Rank:       RankECDSAP384,
	},
	{
		KeyType:    "ssh-rsa",
		SigAlg:     "rsa-sha2-512",
		KeygenType: "rsa",
		KeygenBits: 4096,
		Display:    "rsa-4096",
		Rank:       RankRSA4096SHA512,
	},
}

// Targets returns a copy of the compiled level ladder, best first. A copy is
// returned so callers cannot mutate the shared table.
func Targets() []Target {
	out := make([]Target, len(targets))
	copy(out, targets)
	return out
}

// DisplayName returns the short report name for an existing key.
func DisplayName(keyType string, bits int, sigAlg string) string {
	switch keyType {
	case "ssh-mldsa87-p384":
		return "mldsa87-p384"
	case "ssh-mldsa44-ed25519":
		return "mldsa44-ed25519"
	case "ecdsa-sha2-nistp384":
		return "ecdsa-p384"
	case "ecdsa-sha2-nistp521":
		return "ecdsa-p521"
	case "ecdsa-sha2-nistp256":
		return "ecdsa-p256"
	case "sk-ecdsa-sha2-nistp256@openssh.com":
		return "sk-ecdsa-p256"
	case "ssh-ed25519":
		return "ed25519"
	case "sk-ssh-ed25519@openssh.com":
		return "sk-ed25519"
	case "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa":
		if bits >= 4096 {
			if bits == 4096 {
				return "rsa-4096"
			}
			return fmt.Sprintf("rsa-%d", bits)
		}
		return fmt.Sprintf("rsa-%d", bits)
	case "ssh-dss":
		return "dsa"
	default:
		if keyType == "" {
			return "unknown"
		}
		return keyType
	}
}

// Rank rates an existing key for the "equal or better -> do nothing" rule.
// Higher is better. Only the four Target rungs are upgrade destinations.
func Rank(keyType string, bits int, sigAlg string) int {
	switch keyType {
	case "ssh-mldsa87-p384":
		return RankMLDSA87P384
	case "ssh-mldsa44-ed25519":
		return RankMLDSA44Ed25519
	case "ecdsa-sha2-nistp521":
		// Not an upgrade target, but stronger than P-384; do not downgrade it.
		return RankECDSAP521
	case "ecdsa-sha2-nistp384":
		return RankECDSAP384
	case "ecdsa-sha2-nistp256", "sk-ecdsa-sha2-nistp256@openssh.com":
		return RankECDSAP256
	case "ssh-ed25519", "sk-ssh-ed25519@openssh.com":
		return RankSSHEd25519
	case "ssh-rsa", "rsa-sha2-512", "rsa-sha2-256":
		if bits >= 4096 {
			if sigAlg == "rsa-sha2-512" {
				return RankRSA4096SHA512
			}
			return RankRSA4096WeakSig
		}
		r := 10 + bits/512
		if r >= RankECDSAP256 {
			r = RankECDSAP256 - 1
		}
		return r
	case "ssh-dss":
		return RankDSA
	default:
		return 0
	}
}

// SupportedCurrentKeyType reports whether ssh-upkey knows how to rank and
// safely replace a current key of this type. Unknown/future types and
// hardware-backed sk-* keys are left alone rather than risking a downgrade or
// silently replacing a hardware key with a software key.
func SupportedCurrentKeyType(keyType string) bool {
	switch keyType {
	case "ssh-mldsa87-p384", "ssh-mldsa44-ed25519",
		"ecdsa-sha2-nistp521", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256",
		"ssh-ed25519", "ssh-rsa", "rsa-sha2-512", "rsa-sha2-256", "ssh-dss":
		return true
	default:
		return false
	}
}

// KeyFileBase returns the conventional OpenSSH default file stem for a current
// key type, used only when the accepted key came from ssh-agent and has no
// IdentityFile path in the configuration.
func KeyFileBase(keyType string) string {
	switch keyType {
	case "ssh-mldsa87-p384":
		return "id_mldsa87_p384"
	case "ssh-mldsa44-ed25519":
		return "id_mldsa44_ed25519"
	case "ecdsa-sha2-nistp521":
		return "id_ecdsa"
	case "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp256":
		return "id_ecdsa"
	case "ssh-ed25519":
		return "id_ed25519"
	case "ssh-rsa":
		return "id_rsa"
	case "ssh-dss":
		return "id_dsa"
	default:
		return "id_key"
	}
}

// DefaultFileBase returns the standard OpenSSH default key-file stem for a
// target level (for example id_rsa or id_ecdsa).
func DefaultFileBase(t Target) string {
	switch t.KeyType {
	case "ssh-mldsa87-p384":
		return "id_mldsa87_p384"
	case "ssh-mldsa44-ed25519":
		return "id_mldsa44_ed25519"
	case "ecdsa-sha2-nistp384":
		return "id_ecdsa"
	case "ssh-rsa":
		return "id_rsa"
	default:
		return "id_key"
	}
}

// IsDefaultKeyFileBase reports whether base is one of OpenSSH's conventional
// default identity file names.
func IsDefaultKeyFileBase(base string) bool {
	switch base {
	case "id_rsa", "id_ecdsa", "id_ed25519", "id_ed25519_sk", "id_ecdsa_sk",
		"id_ecdsa384_sk", "id_dsa", "id_mldsa44_ed25519", "id_mldsa87_p384":
		return true
	default:
		return false
	}
}

// AlternateDefaultFileBase returns a collision-friendly standard-style name
// when the primary default file name is occupied by an incompatible key (for
// example id_ecdsa holding a P-256 key when proposing P-384).
func AlternateDefaultFileBase(t Target) string {
	switch t.KeyType {
	case "ecdsa-sha2-nistp384":
		return "id_ecdsa_p384"
	case "ssh-rsa":
		return "id_rsa_4096"
	default:
		return ""
	}
}
