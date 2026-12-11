package webauthn

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	jsonv2 "encoding/json/v2"
	"fmt"
	"strings"

	"github.com/fxamacker/cbor/v2"
	"github.com/smartcard-go/ctap"
)

// VerifyOptions configures Relying Party verification of WebAuthn registration
// and authentication responses.
type VerifyOptions struct {
	ExpectedChallenge     []byte
	ExpectedOrigin        string
	ExpectedRPID          string
	ExpectedAppID         string
	RequireUserPresence   *bool // defaults to true when nil
	RequireUserVerified   bool
	AllowCrossOrigin      bool
	AllowInsecureOrigin   bool
	StoredSignCount       uint32
	RejectClonedSignCount bool
}

// VerifiedRegistration holds the validated Relying Party credential record from VerifyRegistration.
type VerifiedRegistration struct {
	CredentialID        Base64URL
	CredentialPublicKey *ctap.COSEKey
	SignCount           uint32
	AAGUID              []byte
	UserPresent         bool
	UserVerified        bool
	BackupEligible      bool
	BackedUp            bool
	Attestation         *ctap.AttestationResult
	AuthData            *ctap.AuthData
	ClientData          CollectedClientData
}

// VerifiedAuthentication holds the validated assertion metadata from VerifyAuthentication.
type VerifiedAuthentication struct {
	CredentialID    Base64URL
	SignCount       uint32
	UserPresent     bool
	UserVerified    bool
	BackupEligible  bool
	BackedUp        bool
	SignCountCloned bool
	UsedAppID       bool
	AuthData        *ctap.AuthData
	ClientData      CollectedClientData
}

// VerifyRegistration validates a WebAuthn registration credential (CollectedClientData,
// CBOR attestationObject, RPIDHash, UP/UV flags, and cryptographic attestation).
func VerifyRegistration(cred *CreationCredential, opts VerifyOptions) (*VerifiedRegistration, error) {
	if cred == nil {
		return nil, fmt.Errorf("%w: nil creation credential", ErrInvalidAttestation)
	}
	if cred.Type != CredentialTypePublicKey {
		return nil, fmt.Errorf("%w: unexpected credential type %q", ErrInvalidAttestation, cred.Type)
	}
	if len(opts.ExpectedChallenge) == 0 {
		return nil, fmt.Errorf("%w: expected challenge is empty", ErrInvalidClientData)
	}

	rpID, canonicalOrigin, err := ValidateOriginAndRPID(opts.ExpectedOrigin, opts.ExpectedRPID, opts.AllowInsecureOrigin)
	if err != nil {
		return nil, err
	}

	clientData, err := verifyClientData(cred.Response.ClientDataJSON, ClientDataTypeCreate, opts.ExpectedChallenge, canonicalOrigin, opts)
	if err != nil {
		return nil, err
	}

	var attObj struct {
		Fmt      string          `cbor:"fmt"`
		AttStmt  cbor.RawMessage `cbor:"attStmt"`
		AuthData []byte          `cbor:"authData"`
	}
	if err := cbor.Unmarshal(cred.Response.AttestationObject, &attObj); err != nil {
		return nil, fmt.Errorf("%w: decode attestationObject CBOR: %v", ErrInvalidAttestation, err)
	}
	if attObj.Fmt == "" || len(attObj.AuthData) == 0 {
		return nil, fmt.Errorf("%w: attestationObject missing fmt or authData", ErrInvalidAttestation)
	}

	ad, err := ctap.ParseAuthData(attObj.AuthData)
	if err != nil {
		return nil, fmt.Errorf("%w: parse authenticatorData: %v", ErrInvalidAttestation, err)
	}

	expectedRPHash := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(ad.RPIDHash[:], expectedRPHash[:]) != 1 {
		return nil, fmt.Errorf("%w: authData rpIdHash mismatch for %q", ErrRPIDMismatch, rpID)
	}

	if err := checkAuthDataFlags(ad, opts); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAttestation, err)
	}
	if ad.Flags&ctap.FlagAT == 0 || ad.CredentialPublicKey == nil {
		return nil, fmt.Errorf("%w: authData missing attested credential data", ErrInvalidAttestation)
	}
	if len(cred.RawID) > 0 && !bytes.Equal(cred.RawID, ad.CredentialID) {
		return nil, fmt.Errorf("%w: credential rawId does not match authData credentialId", ErrInvalidAttestation)
	}

	mcResp := &ctap.MakeCredentialResponse{
		Format:     attObj.Fmt,
		AuthData:   attObj.AuthData,
		AttStmtRaw: attObj.AttStmt,
	}
	if len(attObj.AttStmt) > 0 {
		if attObj.Fmt == "compound" {
			if err := cbor.Unmarshal(attObj.AttStmt, &mcResp.CompoundAttStmt); err != nil {
				return nil, fmt.Errorf("%w: decode compound attStmt: %v", ErrInvalidAttestation, err)
			}
		} else {
			if err := cbor.Unmarshal(attObj.AttStmt, &mcResp.AttStmt); err != nil {
				return nil, fmt.Errorf("%w: decode attStmt: %v", ErrInvalidAttestation, err)
			}
		}
	}

	clientDataHash := sha256.Sum256(cred.Response.ClientDataJSON)
	attResult, err := ctap.VerifyAttestation(mcResp, clientDataHash[:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAttestation, err)
	}

	return &VerifiedRegistration{
		CredentialID:        Base64URL(bytes.Clone(ad.CredentialID)),
		CredentialPublicKey: ad.CredentialPublicKey,
		SignCount:           ad.SignCount,
		AAGUID:              bytes.Clone(ad.AAGUID),
		UserPresent:         ad.Flags&ctap.FlagUP != 0,
		UserVerified:        ad.Flags&ctap.FlagUV != 0,
		BackupEligible:      ad.Flags&ctap.FlagBE != 0,
		BackedUp:            ad.Flags&ctap.FlagBS != 0,
		Attestation:         attResult,
		AuthData:            ad,
		ClientData:          clientData,
	}, nil
}

// VerifyAuthentication validates a WebAuthn assertion credential against a stored COSE public key.
func VerifyAuthentication(cred *AssertionCredential, pub *ctap.COSEKey, opts VerifyOptions) (*VerifiedAuthentication, error) {
	if pub == nil {
		return nil, fmt.Errorf("%w: nil stored COSE public key", ErrInvalidAssertion)
	}
	cpk, err := pub.CryptoPublicKey()
	if err != nil {
		return nil, fmt.Errorf("%w: parse stored COSE public key: %v", ErrInvalidAssertion, err)
	}
	return VerifyAuthenticationWithPublicKey(cred, pub.Algorithm, cpk, opts)
}

// VerifyAuthenticationWithPublicKey validates a WebAuthn assertion credential against a
// standard crypto.PublicKey and COSE algorithm identifier (or alg=0 to infer from pub).
func VerifyAuthenticationWithPublicKey(cred *AssertionCredential, alg int, pub crypto.PublicKey, opts VerifyOptions) (*VerifiedAuthentication, error) {
	if cred == nil {
		return nil, fmt.Errorf("%w: nil assertion credential", ErrInvalidAssertion)
	}
	if pub == nil {
		return nil, fmt.Errorf("%w: nil stored public key", ErrInvalidAssertion)
	}
	if cred.Type != CredentialTypePublicKey {
		return nil, fmt.Errorf("%w: unexpected credential type %q", ErrInvalidAssertion, cred.Type)
	}
	if len(opts.ExpectedChallenge) == 0 {
		return nil, fmt.Errorf("%w: expected challenge is empty", ErrInvalidClientData)
	}

	rpID, canonicalOrigin, err := ValidateOriginAndRPID(opts.ExpectedOrigin, opts.ExpectedRPID, opts.AllowInsecureOrigin)
	if err != nil {
		return nil, err
	}
	if opts.ExpectedAppID != "" {
		if err := ValidateAppID(opts.ExpectedAppID, canonicalOrigin, rpID, opts.AllowInsecureOrigin); err != nil {
			return nil, err
		}
	}

	clientData, err := verifyClientData(cred.Response.ClientDataJSON, ClientDataTypeGet, opts.ExpectedChallenge, canonicalOrigin, opts)
	if err != nil {
		return nil, err
	}

	ad, err := ctap.ParseAuthData(cred.Response.AuthenticatorData)
	if err != nil {
		return nil, fmt.Errorf("%w: parse authenticatorData: %v", ErrInvalidAssertion, err)
	}

	hashTarget := rpID
	usedAppID := false
	rpHash := sha256.Sum256([]byte(rpID))
	if subtle.ConstantTimeCompare(ad.RPIDHash[:], rpHash[:]) != 1 {
		if opts.ExpectedAppID != "" {
			appHash := sha256.Sum256([]byte(opts.ExpectedAppID))
			if subtle.ConstantTimeCompare(ad.RPIDHash[:], appHash[:]) == 1 {
				hashTarget = opts.ExpectedAppID
				usedAppID = true
			} else {
				return nil, fmt.Errorf("%w: authData rpIdHash matches neither rpId nor appid", ErrRPIDMismatch)
			}
		} else {
			return nil, fmt.Errorf("%w: authData rpIdHash mismatch for %q", ErrRPIDMismatch, rpID)
		}
	}

	if err := checkAuthDataFlags(ad, opts); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAssertion, err)
	}

	clientDataHash := sha256.Sum256(cred.Response.ClientDataJSON)
	assertion := &ctap.Assertion{
		AuthData:  cred.Response.AuthenticatorData,
		Signature: cred.Response.Signature,
	}
	if err := ctap.VerifyAssertionWithPublicKey(assertion, alg, pub, hashTarget, clientDataHash[:]); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidAssertion, err)
	}

	cloned := false
	if ad.SignCount != 0 || opts.StoredSignCount != 0 {
		if ad.SignCount <= opts.StoredSignCount {
			cloned = true
			if opts.RejectClonedSignCount {
				return nil, fmt.Errorf("%w: signCount did not advance (%d <= %d)", ErrInvalidAssertion, ad.SignCount, opts.StoredSignCount)
			}
		}
	}

	return &VerifiedAuthentication{
		CredentialID:    cred.RawID.Clone(),
		SignCount:       ad.SignCount,
		UserPresent:     ad.Flags&ctap.FlagUP != 0,
		UserVerified:    ad.Flags&ctap.FlagUV != 0,
		BackupEligible:  ad.Flags&ctap.FlagBE != 0,
		BackedUp:        ad.Flags&ctap.FlagBS != 0,
		SignCountCloned: cloned,
		UsedAppID:       usedAppID,
		AuthData:        ad,
		ClientData:      clientData,
	}, nil
}

func verifyClientData(raw []byte, expectedType string, expectedChallenge []byte, canonicalOrigin string, opts VerifyOptions) (CollectedClientData, error) {
	if len(raw) == 0 {
		return CollectedClientData{}, fmt.Errorf("%w: empty clientDataJSON", ErrInvalidClientData)
	}
	var cd CollectedClientData
	if err := jsonv2.Unmarshal(raw, &cd); err != nil {
		return CollectedClientData{}, fmt.Errorf("%w: parse JSON: %v", ErrInvalidClientData, err)
	}
	if cd.Type != expectedType {
		return CollectedClientData{}, fmt.Errorf("%w: unexpected clientData type %q (want %q)", ErrInvalidClientData, cd.Type, expectedType)
	}

	challengeBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(cd.Challenge, "="))
	if err != nil {
		return CollectedClientData{}, fmt.Errorf("%w: decode challenge: %v", ErrInvalidClientData, err)
	}
	if len(challengeBytes) != len(expectedChallenge) || subtle.ConstantTimeCompare(challengeBytes, expectedChallenge) != 1 {
		return CollectedClientData{}, fmt.Errorf("%w: challenge mismatch", ErrInvalidClientData)
	}

	if cd.CrossOrigin && !opts.AllowCrossOrigin {
		return CollectedClientData{}, fmt.Errorf("%w: cross-origin WebAuthn request not permitted", ErrInvalidClientData)
	}

	_, actualOrigin, err := ValidateOriginAndRPID(cd.Origin, "", opts.AllowInsecureOrigin)
	if err != nil {
		return CollectedClientData{}, fmt.Errorf("%w: %v", ErrInvalidClientData, err)
	}
	if actualOrigin != canonicalOrigin {
		return CollectedClientData{}, fmt.Errorf("%w: origin mismatch %q (want %q)", ErrInvalidOrigin, actualOrigin, canonicalOrigin)
	}
	return cd, nil
}

func checkAuthDataFlags(ad *ctap.AuthData, opts VerifyOptions) error {
	requireUP := true
	if opts.RequireUserPresence != nil {
		requireUP = *opts.RequireUserPresence
	}
	if requireUP && ad.Flags&ctap.FlagUP == 0 {
		return fmt.Errorf("user present (UP) flag is not set")
	}
	if opts.RequireUserVerified && ad.Flags&ctap.FlagUV == 0 {
		return fmt.Errorf("user verified (UV) flag is required but not set")
	}
	return nil
}
