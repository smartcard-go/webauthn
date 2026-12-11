package webauthn

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/smartcard-go/ctap"
)

const prfSaltDomainPrefix = "WebAuthn PRF\x00"

// DerivePRFSalt computes the CTAP2 hmac-secret 32-byte salt from a WebAuthn PRF
// input per W3C WebAuthn Level 3: SHA-256("WebAuthn PRF\x00" || input).
func DerivePRFSalt(input []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(prfSaltDomainPrefix))
	h.Write(input)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// ResolvePRFInputs resolves WebAuthn PRFInputs for a credential ID (if known) into
// CTAP2 HMACSecretInput salts. When no PRF values apply to the credential, it
// returns (nil, nil).
func ResolvePRFInputs(prf *PRFInputs, credID []byte) (*ctap.HMACSecretInput, error) {
	if prf == nil {
		return nil, nil
	}

	// Validate EvalByCredential keys per W3C WebAuthn Level 3.
	for k := range prf.EvalByCredential {
		trimmed := strings.TrimRight(k, "=")
		if _, err := base64.RawURLEncoding.DecodeString(trimmed); err != nil {
			return nil, fmt.Errorf("webauthn: invalid evalByCredential key %q: %w", k, err)
		}
	}

	selected := prf.Eval
	if len(credID) > 0 && len(prf.EvalByCredential) > 0 {
		encoded := Base64URL(credID).String()
		if v, ok := prf.EvalByCredential[encoded]; ok {
			copyVal := v
			selected = &copyVal
		} else {
			for k, v := range prf.EvalByCredential {
				if strings.TrimRight(k, "=") == encoded {
					copyVal := v
					selected = &copyVal
					break
				}
			}
		}
	}

	if selected == nil {
		return nil, nil
	}
	if selected.First == nil {
		return nil, fmt.Errorf("webauthn: prf eval missing required first input")
	}

	salt1 := DerivePRFSalt(selected.First)
	in := &ctap.HMACSecretInput{
		Salt1: salt1[:],
	}
	if selected.Second != nil {
		salt2 := DerivePRFSalt(selected.Second)
		in.Salt2 = salt2[:]
	}
	return in, nil
}
