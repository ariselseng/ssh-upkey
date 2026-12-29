package app

import (
	"context"
	"strings"

	"github.com/ariselseng/ssh-upkey/internal/level"
	"github.com/ariselseng/ssh-upkey/internal/sshutil"
)

// directTest verifies a new key in a completely fresh connection, bypassing
// ControlMaster. It first forces exactly the target signature algorithm with
// PubkeyAcceptedAlgorithms and also requires the accepted fingerprint and the
// logged signing algorithm to match.
//
// Some OpenSSH builds (observed on Fedora OpenSSH 10.6p1) let
// PubkeyAcceptedAlgorithms also replace the host-key algorithm list, which
// makes key exchange fail with "no matching host key type" or a false host-key
// mismatch. Only for such host-key negotiation errors, and without weakening
// host-key checking, the test is retried without that option and the signing
// algorithm from the verbose log is checked strictly instead.
func (a *App) directTest(ctx context.Context, host string, ki keyInfo, target level.Target) (bool, string) {
	ok, detail, hostKeyFailure := a.runDirectTest(ctx, host, ki, target, true)
	if ok {
		return true, ""
	}
	if !hostKeyFailure {
		return false, detail
	}
	ok, detail, _ = a.runDirectTest(ctx, host, ki, target, false)
	if ok {
		return true, ""
	}
	return false, detail
}

func (a *App) runDirectTest(ctx context.Context, host string, ki keyInfo, target level.Target, forceAlgorithm bool) (ok bool, detail string, hostKeyFailure bool) {
	args := []string{
		"-vvv", "-T",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "BatchMode=yes",
		"-o", "IdentitiesOnly=yes",
		"-o", "PreferredAuthentications=publickey",
		"-o", "PubkeyAuthentication=yes",
		"-o", "PasswordAuthentication=no",
		"-o", "KbdInteractiveAuthentication=no",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "FingerprintHash=sha256",
		"-o", "ConnectTimeout=15",
		"-i", ki.path,
	}
	if forceAlgorithm {
		args = append(args, "-o", "PubkeyAcceptedAlgorithms="+target.SigAlg)
	}
	args = append(args, host, "true")

	res := a.Ex.Run(ctx, nil, sshBinary, args...)
	if !res.OK() {
		hostKeyFailure = isHostKeyNegotiationError(res.Stderr)
		if res.Err != nil {
			return false, sanitize(res.Err.Error()), hostKeyFailure
		}
		return false, sshutil.ShortError(res.Stderr), hostKeyFailure
	}

	info := sshutil.ParseDebugLog(res.Stderr)
	fp := sshutil.NormalizeFingerprint(info.Fingerprint)
	if fp == "" {
		return false, "direct test is missing a key fingerprint in the ssh log", false
	}
	if fp != ki.fp {
		return false, "direct test used a different key", false
	}
	if info.SigningAlg == "" {
		return false, "direct test is missing a signature algorithm in the ssh log", false
	}
	if info.SigningAlg != target.SigAlg {
		return false, "direct test used signature " + sanitize(info.SigningAlg) + " instead of " + target.SigAlg, false
	}
	return true, "", false
}

func isHostKeyNegotiationError(stderr []byte) bool {
	s := string(stderr)
	return strings.Contains(s, "no matching host key type") ||
		strings.Contains(s, "REMOTE HOST IDENTIFICATION HAS CHANGED") ||
		strings.Contains(s, "Host key verification failed")
}

// normalTestResult is the outcome of a normalTest connection.
type normalTestResult struct {
	OK          bool
	Fingerprint string
	SigningAlg  string
	Detail      string
}

// normalTest exercises the user's ordinary ssh host configuration in a fresh
// connection. It returns the accepted key fingerprint and signing algorithm so
// the caller can check that the intended key and level are really in use.
func (a *App) normalTest(ctx context.Context, host string) normalTestResult {
	args := []string{
		"-vvv", "-T",
		"-o", "ControlMaster=no",
		"-o", "ControlPath=none",
		"-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes",
		"-o", "UpdateHostKeys=no",
		"-o", "FingerprintHash=sha256",
		"-o", "ConnectTimeout=15",
		host,
		"true",
	}
	res := a.Ex.Run(ctx, nil, sshBinary, args...)
	info := sshutil.ParseDebugLog(res.Stderr)
	if res.OK() {
		return normalTestResult{
			OK:          true,
			Fingerprint: sshutil.NormalizeFingerprint(info.Fingerprint),
			SigningAlg:  info.SigningAlg,
		}
	}
	if res.Err != nil {
		return normalTestResult{Detail: sanitize(res.Err.Error())}
	}
	return normalTestResult{Detail: sshutil.ShortError(res.Stderr)}
}
