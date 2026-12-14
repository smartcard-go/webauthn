package webauthn

import (
	"crypto/sha256"
	"errors"
	"testing"
)

func TestValidateOriginAndRPID(t *testing.T) {
	tests := []struct {
		name          string
		origin        string
		rpID          string
		allowInsecure bool
		wantRPID      string
		wantOrigin    string
		wantErr       error
	}{
		{
			name:       "https exact match",
			origin:     "https://vault.bitwarden.com",
			rpID:       "vault.bitwarden.com",
			wantRPID:   "vault.bitwarden.com",
			wantOrigin: "https://vault.bitwarden.com",
		},
		{
			name:       "https parent domain rpId",
			origin:     "https://login.vault.example.com:8443",
			rpID:       "example.com",
			wantRPID:   "example.com",
			wantOrigin: "https://login.vault.example.com:8443",
		},
		{
			name:       "empty rpId defaults to origin host",
			origin:     "https://Vault.Example.COM",
			rpID:       "",
			wantRPID:   "vault.example.com",
			wantOrigin: "https://vault.example.com",
		},
		{
			name:       "loopback http localhost",
			origin:     "http://localhost:8080",
			rpID:       "localhost",
			wantRPID:   "localhost",
			wantOrigin: "http://localhost:8080",
		},
		{
			name:       "loopback http 127.0.0.1",
			origin:     "http://127.0.0.1:41234",
			rpID:       "127.0.0.1",
			wantRPID:   "127.0.0.1",
			wantOrigin: "http://127.0.0.1:41234",
		},
		{
			name:       "loopback http ipv6",
			origin:     "http://[::1]:9000",
			rpID:       "::1",
			wantRPID:   "::1",
			wantOrigin: "http://[::1]:9000",
		},
		{
			name:    "non-loopback http rejected by default",
			origin:  "http://vault.example.com",
			rpID:    "vault.example.com",
			wantErr: ErrInvalidOrigin,
		},
		{
			name:          "non-loopback http allowed when opted in",
			origin:        "http://vault.example.com:8080",
			rpID:          "example.com",
			allowInsecure: true,
			wantRPID:      "example.com",
			wantOrigin:    "http://vault.example.com:8080",
		},
		{
			name:    "origin with path rejected",
			origin:  "https://example.com/login",
			rpID:    "example.com",
			wantErr: ErrInvalidOrigin,
		},
		{
			name:    "unsupported scheme rejected",
			origin:  "javascript:alert(1)",
			rpID:    "example.com",
			wantErr: ErrInvalidOrigin,
		},
		{
			name:    "rpId unrelated domain rejected",
			origin:  "https://evil.example.org",
			rpID:    "example.com",
			wantErr: ErrRPIDMismatch,
		},
		{
			name:    "single label suffix rejected",
			origin:  "https://evil.com",
			rpID:    "com",
			wantErr: ErrRPIDMismatch,
		},
		{
			name:    "multi-label public suffix co.uk rejected",
			origin:  "https://evil.co.uk",
			rpID:    "co.uk",
			wantErr: ErrRPIDMismatch,
		},
		{
			name:    "private public suffix github.io rejected",
			origin:  "https://evil.github.io",
			rpID:    "github.io",
			wantErr: ErrRPIDMismatch,
		},
		{
			name:       "registrable example.co.uk parent accepted",
			origin:     "https://login.example.co.uk",
			rpID:       "example.co.uk",
			wantRPID:   "example.co.uk",
			wantOrigin: "https://login.example.co.uk",
		},
		{
			name:       "registrable example.test parent accepted",
			origin:     "https://vault.example.test",
			rpID:       "example.test",
			wantRPID:   "example.test",
			wantOrigin: "https://vault.example.test",
		},
		{
			name:    "bare test suffix rejected",
			origin:  "https://vault.test",
			rpID:    "test",
			wantErr: ErrRPIDMismatch,
		},
		{
			name:    "ip origin rejects suffix",
			origin:  "http://127.0.0.1:8080",
			rpID:    "0.0.1",
			wantErr: ErrRPIDMismatch,
		},
		{
			name:    "rpId with port rejected",
			origin:  "https://example.com:8443",
			rpID:    "example.com:8443",
			wantErr: ErrRPIDMismatch,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotRPID, gotOrigin, err := ValidateOriginAndRPID(tc.origin, tc.rpID, tc.allowInsecure)
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("ValidateOriginAndRPID(%q, %q) err = %v, want errors.Is %v", tc.origin, tc.rpID, err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("ValidateOriginAndRPID(%q, %q) unexpected err: %v", tc.origin, tc.rpID, err)
			}
			if gotRPID != tc.wantRPID {
				t.Fatalf("rpID = %q, want %q", gotRPID, tc.wantRPID)
			}
			if gotOrigin != tc.wantOrigin {
				t.Fatalf("origin = %q, want %q", gotOrigin, tc.wantOrigin)
			}
		})
	}
}

func TestValidateAppID(t *testing.T) {
	if err := ValidateAppID("https://example.com/app-id.json", "https://login.example.com", "example.com", false); err != nil {
		t.Fatalf("valid appid failed: %v", err)
	}
	if err := ValidateAppID("https://evil.org/app-id.json", "https://login.example.com", "example.com", false); !errors.Is(err, ErrRPIDMismatch) {
		t.Fatalf("unrelated appid err = %v, want ErrRPIDMismatch", err)
	}
}

func TestDerivePRFSaltAndResolveInputs(t *testing.T) {
	input := []byte("bitwarden-prf-input")
	want := sha256.Sum256(append([]byte("WebAuthn PRF\x00"), input...))
	got := DerivePRFSalt(input)
	if got != want {
		t.Fatalf("DerivePRFSalt mismatch: got %x, want %x", got, want)
	}

	credA := Base64URL([]byte{1, 2, 3, 4})
	credB := Base64URL([]byte{5, 6, 7, 8})
	prfIn := &PRFInputs{
		Eval: &PRFValues{First: []byte("default-first")},
		EvalByCredential: map[string]PRFValues{
			credA.String(): {
				First:  []byte("credA-first"),
				Second: []byte("credA-second"),
			},
		},
	}

	resA, err := ResolvePRFInputs(prfIn, credA)
	if err != nil {
		t.Fatalf("ResolvePRFInputs(credA): %v", err)
	}
	wantA1 := DerivePRFSalt([]byte("credA-first"))
	wantA2 := DerivePRFSalt([]byte("credA-second"))
	if string(resA.Salt1) != string(wantA1[:]) || string(resA.Salt2) != string(wantA2[:]) {
		t.Fatalf("credA salts did not override eval")
	}

	resB, err := ResolvePRFInputs(prfIn, credB)
	if err != nil {
		t.Fatalf("ResolvePRFInputs(credB): %v", err)
	}
	wantB1 := DerivePRFSalt([]byte("default-first"))
	if string(resB.Salt1) != string(wantB1[:]) || len(resB.Salt2) != 0 {
		t.Fatalf("credB did not fall back to default eval")
	}

	badIn := &PRFInputs{
		EvalByCredential: map[string]PRFValues{
			"not+valid/base64!": {First: []byte("x")},
		},
	}
	if _, err := ResolvePRFInputs(badIn, credA); err == nil {
		t.Fatal("expected error for invalid evalByCredential key")
	}
}
