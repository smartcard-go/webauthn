package webauthn

import (
	"bytes"
	"encoding/base64"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"strings"
)

// Sentinel errors returned by WebAuthn client and Relying Party operations.
var (
	ErrNoDevices          = errors.New("webauthn: no security keys found")
	ErrPRFUnsupported     = errors.New("webauthn: authenticator does not support hmac-secret/prf")
	ErrInvalidOrigin      = errors.New("webauthn: invalid origin")
	ErrRPIDMismatch       = errors.New("webauthn: rpId does not match caller origin")
	ErrCancelled          = errors.New("webauthn: operation cancelled")
	ErrNoCredentials      = errors.New("webauthn: no matching credentials found")
	ErrPINRequired        = errors.New("webauthn: authenticator PIN required")
	ErrPINLocked          = errors.New("webauthn: authenticator PIN locked")
	ErrInvalidClientData  = errors.New("webauthn: invalid clientDataJSON")
	ErrInvalidAttestation = errors.New("webauthn: invalid attestation")
	ErrInvalidAssertion   = errors.New("webauthn: invalid assertion")
	ErrNotSupported       = errors.New("webauthn: requested operation not supported by authenticator")
)

// Standard WebAuthn user verification, resident key, attachment, and attestation constants.
const (
	CredentialTypePublicKey = "public-key"

	ClientDataTypeCreate = "webauthn.create"
	ClientDataTypeGet    = "webauthn.get"

	UserVerificationRequired    = "required"
	UserVerificationPreferred   = "preferred"
	UserVerificationDiscouraged = "discouraged"

	ResidentKeyRequired    = "required"
	ResidentKeyPreferred   = "preferred"
	ResidentKeyDiscouraged = "discouraged"

	AttachmentPlatform      = "platform"
	AttachmentCrossPlatform = "cross-platform"

	AttestationNone       = "none"
	AttestationIndirect   = "indirect"
	AttestationDirect     = "direct"
	AttestationEnterprise = "enterprise"

	LargeBlobSupportRequired  = "required"
	LargeBlobSupportPreferred = "preferred"

	TransportUSB       = "usb"
	TransportNFC       = "nfc"
	TransportBLE       = "ble"
	TransportSmartCard = "smart-card"
	TransportHybrid    = "hybrid"
	TransportInternal  = "internal"
)

// Base64URL represents binary data encoded as unpadded base64url in WebAuthn JSON payloads.
type Base64URL []byte

// String returns the unpadded base64url representation of b.
func (b Base64URL) String() string {
	return base64.RawURLEncoding.EncodeToString(b)
}

// Clone returns an independent copy of b (preserving nil vs empty).
func (b Base64URL) Clone() Base64URL {
	return Base64URL(bytes.Clone(b))
}

// Clear overwrites the underlying byte slice with zeroes.
func (b Base64URL) Clear() {
	clear(b)
}

// MarshalJSON encodes b as an unpadded base64url JSON string, or null if nil.
func (b Base64URL) MarshalJSON() ([]byte, error) {
	if b == nil {
		return []byte("null"), nil
	}
	enc := base64.RawURLEncoding.EncodeToString(b)
	out := make([]byte, len(enc)+2)
	out[0] = '"'
	copy(out[1:], enc)
	out[len(out)-1] = '"'
	return out, nil
}

// UnmarshalJSON decodes a base64url JSON string (tolerating optional '=' padding) or null.
func (b *Base64URL) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if bytes.Equal(trimmed, []byte("null")) {
		*b = nil
		return nil
	}
	if len(trimmed) < 2 || trimmed[0] != '"' || trimmed[len(trimmed)-1] != '"' {
		return fmt.Errorf("webauthn: base64url field must be a JSON string")
	}
	var s string
	if err := jsonv2.Unmarshal(trimmed, &s); err != nil {
		return fmt.Errorf("webauthn: invalid base64url JSON string: %w", err)
	}
	s = strings.TrimRight(s, "=")
	decoded, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return fmt.Errorf("webauthn: invalid base64url encoding: %w", err)
	}
	if decoded == nil {
		decoded = []byte{}
	}
	*b = Base64URL(decoded)
	return nil
}

// CollectedClientData represents the W3C WebAuthn CollectedClientData structure.
type CollectedClientData struct {
	Type        string `json:"type"`
	Challenge   string `json:"challenge"`
	Origin      string `json:"origin"`
	CrossOrigin bool   `json:"crossOrigin,omitzero"`
	TopOrigin   string `json:"topOrigin,omitempty"`
}

// RelyingPartyEntity identifies the Relying Party in credential creation options.
type RelyingPartyEntity struct {
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
}

// UserEntity identifies the user account in credential creation options.
type UserEntity struct {
	ID          Base64URL `json:"id"`
	Name        string    `json:"name"`
	DisplayName string    `json:"displayName"`
}

// CredentialParameter specifies a credential type and COSE signature algorithm.
type CredentialParameter struct {
	Type string `json:"type"`
	Alg  int64  `json:"alg"`
}

// CredentialDescriptor identifies an existing public key credential.
type CredentialDescriptor struct {
	Type       string    `json:"type"`
	ID         Base64URL `json:"id"`
	Transports []string  `json:"transports,omitempty"`
}

// AuthenticatorSelection constrains authenticator selection during credential creation.
type AuthenticatorSelection struct {
	AuthenticatorAttachment string `json:"authenticatorAttachment,omitempty"`
	ResidentKey             string `json:"residentKey,omitempty"`
	RequireResidentKey      bool   `json:"requireResidentKey,omitzero"`
	UserVerification        string `json:"userVerification,omitempty"`
}

// PRFValues holds one or two inputs/outputs for the WebAuthn prf extension.
type PRFValues struct {
	First  Base64URL `json:"first"`
	Second Base64URL `json:"second,omitempty"`
}

// Clone returns an independent deep copy of v.
func (v *PRFValues) Clone() *PRFValues {
	if v == nil {
		return nil
	}
	return &PRFValues{
		First:  v.First.Clone(),
		Second: v.Second.Clone(),
	}
}

// Clear wipes secret PRF byte slices in place.
func (v *PRFValues) Clear() {
	if v == nil {
		return
	}
	v.First.Clear()
	v.Second.Clear()
	v.First = nil
	v.Second = nil
}

// PRFInputs configures WebAuthn Level 3 PRF evaluation inputs.
type PRFInputs struct {
	Eval             *PRFValues           `json:"eval,omitempty"`
	EvalByCredential map[string]PRFValues `json:"evalByCredential,omitempty"`
}

// Clear wipes any PRF input salts in place.
func (p *PRFInputs) Clear() {
	if p == nil {
		return
	}
	p.Eval.Clear()
	p.Eval = nil
	for k, v := range p.EvalByCredential {
		v.Clear()
		delete(p.EvalByCredential, k)
	}
}

// PRFOutputs holds the client-side output of the WebAuthn prf extension.
// Keep Results client-side; send only ForRelyingParty() output to a Relying Party.
type PRFOutputs struct {
	Enabled bool       `json:"enabled,omitzero"`
	Results *PRFValues `json:"results,omitempty"`
}

// Clear wipes PRF output material in place.
func (p *PRFOutputs) Clear() {
	if p == nil {
		return
	}
	p.Results.Clear()
	p.Results = nil
}

// CredPropsOutput carries the credential properties extension output.
type CredPropsOutput struct {
	RK bool `json:"rk"`
}

// LargeBlobInputs configures the WebAuthn largeBlob extension.
type LargeBlobInputs struct {
	Support string    `json:"support,omitempty"`
	Read    bool      `json:"read,omitzero"`
	Write   Base64URL `json:"write,omitempty"`
}

// LargeBlobOutputs carries the WebAuthn largeBlob extension output.
type LargeBlobOutputs struct {
	Supported *bool     `json:"supported,omitempty"`
	Blob      Base64URL `json:"blob,omitempty"`
	Written   *bool     `json:"written,omitempty"`
}

// AuthenticationExtensionsClientInputs holds supported WebAuthn client extension inputs.
type AuthenticationExtensionsClientInputs struct {
	PRF       *PRFInputs       `json:"prf,omitempty"`
	CredProps bool             `json:"credProps,omitzero"`
	LargeBlob *LargeBlobInputs `json:"largeBlob,omitempty"`
	AppID     string           `json:"appid,omitempty"`
}

// AuthenticationExtensionsClientOutputs holds supported WebAuthn client extension outputs.
type AuthenticationExtensionsClientOutputs struct {
	PRF       *PRFOutputs       `json:"prf,omitempty"`
	CredProps *CredPropsOutput  `json:"credProps,omitempty"`
	LargeBlob *LargeBlobOutputs `json:"largeBlob,omitempty"`
	AppID     *bool             `json:"appid,omitempty"`
}

// CloneForRelyingParty returns a deep copy with secret PRF.Results stripped so
// client-side PRF keys are never accidentally leaked to a Relying Party.
func (e AuthenticationExtensionsClientOutputs) CloneForRelyingParty() AuthenticationExtensionsClientOutputs {
	out := AuthenticationExtensionsClientOutputs{}
	if e.PRF != nil {
		out.PRF = &PRFOutputs{
			Enabled: e.PRF.Enabled,
		}
	}
	if e.CredProps != nil {
		rk := e.CredProps.RK
		out.CredProps = &CredPropsOutput{RK: rk}
	}
	if e.LargeBlob != nil {
		lb := &LargeBlobOutputs{
			Blob: e.LargeBlob.Blob.Clone(),
		}
		if e.LargeBlob.Supported != nil {
			v := *e.LargeBlob.Supported
			lb.Supported = &v
		}
		if e.LargeBlob.Written != nil {
			v := *e.LargeBlob.Written
			lb.Written = &v
		}
		out.LargeBlob = lb
	}
	if e.AppID != nil {
		v := *e.AppID
		out.AppID = &v
	}
	return out
}

// Clear wipes sensitive extension material (such as PRF results) in place.
func (e *AuthenticationExtensionsClientOutputs) Clear() {
	if e == nil {
		return
	}
	e.PRF.Clear()
	if e.LargeBlob != nil {
		e.LargeBlob.Blob.Clear()
		e.LargeBlob.Blob = nil
	}
}

// CreationOptions models W3C WebAuthn PublicKeyCredentialCreationOptions.
type CreationOptions struct {
	RP                     RelyingPartyEntity                   `json:"rp"`
	User                   UserEntity                           `json:"user"`
	Challenge              Base64URL                            `json:"challenge"`
	PubKeyCredParams       []CredentialParameter                `json:"pubKeyCredParams"`
	Timeout                int                                  `json:"timeout,omitempty"`
	ExcludeCredentials     []CredentialDescriptor                 `json:"excludeCredentials,omitempty"`
	AuthenticatorSelection *AuthenticatorSelection              `json:"authenticatorSelection,omitempty"`
	Attestation            string                               `json:"attestation,omitempty"`
	Hints                  []string                             `json:"hints,omitempty"`
	Extensions             AuthenticationExtensionsClientInputs `json:"extensions,omitzero"`
	CrossOrigin            bool                                 `json:"-"`
	TopOrigin              string                               `json:"-"`
}

// RequestOptions models W3C WebAuthn PublicKeyCredentialRequestOptions.
type RequestOptions struct {
	Challenge        Base64URL                            `json:"challenge"`
	Timeout          int                                  `json:"timeout,omitempty"`
	RPID             string                               `json:"rpId,omitempty"`
	AllowCredentials []CredentialDescriptor               `json:"allowCredentials,omitempty"`
	UserVerification string                               `json:"userVerification,omitempty"`
	Hints            []string                             `json:"hints,omitempty"`
	Extensions       AuthenticationExtensionsClientInputs `json:"extensions,omitzero"`
	CrossOrigin      bool                                 `json:"-"`
	TopOrigin        string                               `json:"-"`
}

// AttestationResponse models AuthenticatorAttestationResponseJSON.
type AttestationResponse struct {
	ClientDataJSON     Base64URL `json:"clientDataJSON"`
	AttestationObject  Base64URL `json:"attestationObject"`
	Transports         []string  `json:"transports,omitempty"`
	AuthenticatorData  Base64URL `json:"authenticatorData,omitempty"`
	PublicKey          Base64URL `json:"publicKey,omitempty"`
	PublicKeyAlgorithm int64     `json:"publicKeyAlgorithm,omitzero"`
}

// AssertionResponse models AuthenticatorAssertionResponseJSON.
type AssertionResponse struct {
	ClientDataJSON    Base64URL `json:"clientDataJSON"`
	AuthenticatorData Base64URL `json:"authenticatorData"`
	Signature         Base64URL `json:"signature"`
	UserHandle        Base64URL `json:"userHandle,omitempty"`
}

// CreationCredential is the result of Client.Create.
type CreationCredential struct {
	ID                      string                                `json:"id"`
	RawID                   Base64URL                             `json:"rawId"`
	Type                    string                                `json:"type"`
	AuthenticatorAttachment string                                `json:"authenticatorAttachment,omitempty"`
	Response                AttestationResponse                   `json:"response"`
	ClientExtensionResults  AuthenticationExtensionsClientOutputs `json:"clientExtensionResults"`
}

// ForRelyingParty returns a deep copy suitable for transmission to a Relying Party,
// stripping secret PRF outputs while keeping non-secret extension flags.
func (c *CreationCredential) ForRelyingParty() *CreationCredential {
	if c == nil {
		return nil
	}
	return &CreationCredential{
		ID:                      c.ID,
		RawID:                   c.RawID.Clone(),
		Type:                    c.Type,
		AuthenticatorAttachment: c.AuthenticatorAttachment,
		Response: AttestationResponse{
			ClientDataJSON:     c.Response.ClientDataJSON.Clone(),
			AttestationObject:  c.Response.AttestationObject.Clone(),
			Transports:         append([]string(nil), c.Response.Transports...),
			AuthenticatorData:  c.Response.AuthenticatorData.Clone(),
			PublicKey:          c.Response.PublicKey.Clone(),
			PublicKeyAlgorithm: c.Response.PublicKeyAlgorithm,
		},
		ClientExtensionResults: c.ClientExtensionResults.CloneForRelyingParty(),
	}
}

// Clear wipes secret extension bytes (such as PRF results) from c.
func (c *CreationCredential) Clear() {
	if c == nil {
		return
	}
	c.ClientExtensionResults.Clear()
}

// AssertionCredential is the result of Client.Get.
type AssertionCredential struct {
	ID                      string                                `json:"id"`
	RawID                   Base64URL                             `json:"rawId"`
	Type                    string                                `json:"type"`
	AuthenticatorAttachment string                                `json:"authenticatorAttachment,omitempty"`
	Response                AssertionResponse                     `json:"response"`
	ClientExtensionResults  AuthenticationExtensionsClientOutputs `json:"clientExtensionResults"`
}

// ForRelyingParty returns a deep copy suitable for transmission to a Relying Party,
// stripping secret PRF outputs while keeping non-secret extension flags.
func (c *AssertionCredential) ForRelyingParty() *AssertionCredential {
	if c == nil {
		return nil
	}
	return &AssertionCredential{
		ID:                      c.ID,
		RawID:                   c.RawID.Clone(),
		Type:                    c.Type,
		AuthenticatorAttachment: c.AuthenticatorAttachment,
		Response: AssertionResponse{
			ClientDataJSON:    c.Response.ClientDataJSON.Clone(),
			AuthenticatorData: c.Response.AuthenticatorData.Clone(),
			Signature:         c.Response.Signature.Clone(),
			UserHandle:        c.Response.UserHandle.Clone(),
		},
		ClientExtensionResults: c.ClientExtensionResults.CloneForRelyingParty(),
	}
}

// Clear wipes secret extension bytes (such as PRF results) from c.
func (c *AssertionCredential) Clear() {
	if c == nil {
		return
	}
	c.ClientExtensionResults.Clear()
}

// ParseCreationOptionsJSON parses W3C PublicKeyCredentialCreationOptionsJSON (either unwrapped
// or inside a {"publicKey": ...} wrapper) using encoding/json/v2.
func ParseCreationOptionsJSON(data []byte) (CreationOptions, error) {
	return parseOptionsJSON[CreationOptions](data)
}

// ParseRequestOptionsJSON parses W3C PublicKeyCredentialRequestOptionsJSON (either unwrapped
// or inside a {"publicKey": ...} wrapper) using encoding/json/v2.
func ParseRequestOptionsJSON(data []byte) (RequestOptions, error) {
	return parseOptionsJSON[RequestOptions](data)
}

func parseOptionsJSON[T CreationOptions | RequestOptions](data []byte) (T, error) {
	var zero T
	var wrapper struct {
		PublicKey jsontext.Value `json:"publicKey"`
	}
	if err := jsonv2.Unmarshal(data, &wrapper, jsonv2.MatchCaseInsensitiveNames(true)); err == nil && len(bytes.TrimSpace(wrapper.PublicKey)) > 0 {
		data = wrapper.PublicKey
	}

	var opts T
	if err := jsonv2.Unmarshal(data, &opts, jsonv2.MatchCaseInsensitiveNames(true)); err != nil {
		return zero, fmt.Errorf("webauthn: parse options JSON: %w", err)
	}
	return opts, nil
}
