package webauthn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	jsonv2 "encoding/json/v2"
	"fmt"

	"github.com/fxamacker/cbor/v2"
	"github.com/smartcard-go/ctap"
)

// Create performs WebAuthn credential creation (navigator.credentials.create) against an authenticator.
func (c *Client) Create(ctx context.Context, origin string, opts CreationOptions) (*CreationCredential, error) {
	if len(opts.Challenge) == 0 {
		return nil, fmt.Errorf("%w: challenge must not be empty", ErrInvalidClientData)
	}

	ctx, cancel := withOptionalTimeout(ctx, opts.Timeout)
	defer cancel()

	rpID, canonicalOrigin, err := ValidateOriginAndRPID(origin, opts.RP.ID, c.allowInsecureOrigin)
	if err != nil {
		return nil, err
	}

	if opts.Extensions.PRF != nil && len(opts.Extensions.PRF.EvalByCredential) > 0 {
		return nil, fmt.Errorf("%w: prf evalByCredential is not permitted during credential creation", ErrNotSupported)
	}
	if opts.Extensions.LargeBlob != nil && (opts.Extensions.LargeBlob.Read || len(opts.Extensions.LargeBlob.Write) > 0) {
		return nil, fmt.Errorf("%w: largeBlob read/write is only supported during authentication", ErrNotSupported)
	}

	clientData := CollectedClientData{
		Type:        ClientDataTypeCreate,
		Challenge:   opts.Challenge.String(),
		Origin:      canonicalOrigin,
		CrossOrigin: opts.CrossOrigin,
		TopOrigin:   opts.TopOrigin,
	}
	clientDataJSON, err := jsonv2.Marshal(clientData)
	if err != nil {
		return nil, fmt.Errorf("webauthn: marshal clientDataJSON: %w", err)
	}
	clientDataHash := sha256.Sum256(clientDataJSON)

	dev, devInfo, cleanup, err := c.openSelectedDevice(ctx)
	if err != nil {
		return nil, err
	}
	defer cleanup()

	info := devInfo.Info
	if info == nil {
		return nil, fmt.Errorf("%w: authenticator does not support CTAP2 GetInfo", ErrNotSupported)
	}

	if opts.AuthenticatorSelection != nil {
		if opts.AuthenticatorSelection.AuthenticatorAttachment == AttachmentPlatform && !info.Options["plat"] {
			return nil, fmt.Errorf("%w: platform authenticator requested", ErrNotSupported)
		}
	}

	supportsRK := info.Options["rk"]
	requireRK := opts.AuthenticatorSelection != nil &&
		(opts.AuthenticatorSelection.ResidentKey == ResidentKeyRequired || opts.AuthenticatorSelection.RequireResidentKey)
	preferRK := opts.AuthenticatorSelection != nil && opts.AuthenticatorSelection.ResidentKey == ResidentKeyPreferred
	if requireRK && !supportsRK {
		return nil, fmt.Errorf("%w: resident key requested but unsupported by authenticator", ErrNotSupported)
	}
	useRK := requireRK || (preferRK && supportsRK)

	uvPref := UserVerificationPreferred
	if opts.AuthenticatorSelection != nil && opts.AuthenticatorSelection.UserVerification != "" {
		uvPref = opts.AuthenticatorSelection.UserVerification
	}

	pinTok, useUVOption, err := c.resolveUserVerification(ctx, dev, devInfo, info, rpID, uvPref, ctap.PermMakeCredential)
	if err != nil {
		return nil, err
	}
	if pinTok != nil {
		defer pinTok.Clear()
	}

	params := make([]ctap.PubKeyCredParam, 0, len(opts.PubKeyCredParams))
	for _, p := range opts.PubKeyCredParams {
		typ := p.Type
		if typ == "" {
			typ = CredentialTypePublicKey
		}
		params = append(params, ctap.PubKeyCredParam{
			Type: typ,
			Alg:  int(p.Alg),
		})
	}
	if len(params) == 0 {
		params = []ctap.PubKeyCredParam{
			{Type: CredentialTypePublicKey, Alg: ctap.COSEAlgES256},
			{Type: CredentialTypePublicKey, Alg: ctap.COSEAlgEdDSA},
		}
	}

	excludeList := make([]ctap.CredentialDescriptor, 0, len(opts.ExcludeCredentials))
	for _, d := range opts.ExcludeCredentials {
		typ := d.Type
		if typ == "" {
			typ = CredentialTypePublicKey
		}
		excludeList = append(excludeList, ctap.CredentialDescriptor{
			Type:       typ,
			ID:         bytes.Clone(d.ID),
			Transports: append([]string(nil), d.Transports...),
		})
	}

	req := ctap.MakeCredentialRequest{
		ClientDataHash: clientDataHash[:],
		RP: ctap.RelyingParty{
			ID:   rpID,
			Name: opts.RP.Name,
		},
		User: ctap.UserEntity{
			ID:          bytes.Clone(opts.User.ID),
			Name:        opts.User.Name,
			DisplayName: opts.User.DisplayName,
		},
		PubKeyCredParams: params,
		ExcludeList:      excludeList,
		Extensions:       map[string]any{},
		Options: map[string]bool{
			"rk": useRK,
		},
		PinToken: pinTok,
	}
	if useUVOption {
		req.Options["uv"] = true
	}
	if opts.Attestation == AttestationEnterprise && info.Options["ep"] {
		req.EnterpriseAttestation = 1
	}

	prfRequested := opts.Extensions.PRF != nil
	if prfRequested && info.SupportsExtension("hmac-secret") {
		req.Extensions["hmac-secret"] = true
	}
	if prfRequested && opts.Extensions.PRF.Eval != nil && info.SupportsExtension("hmac-secret-mc") {
		hmacIn, prfErr := ResolvePRFInputs(opts.Extensions.PRF, nil)
		if prfErr != nil {
			return nil, prfErr
		}
		if hmacIn != nil {
			defer func() {
				clear(hmacIn.Salt1)
				clear(hmacIn.Salt2)
			}()
			req.HMACSecret = hmacIn
		}
	}

	if opts.Extensions.LargeBlob != nil {
		supportsLB := info.Options["largeBlobs"] || info.SupportsExtension("largeBlobKey")
		if opts.Extensions.LargeBlob.Support == LargeBlobSupportRequired && !supportsLB {
			return nil, fmt.Errorf("%w: largeBlob support required but unavailable", ErrNotSupported)
		}
		if supportsLB {
			req.Extensions["largeBlobKey"] = true
		}
	}
	if len(req.Extensions) == 0 {
		req.Extensions = nil
	}

	c.interaction.OnTouchRequired(ctx, devInfo)
	resp, err := dev.MakeCredential(ctx, req)
	if err != nil {
		return nil, mapCTAPError(err)
	}
	if resp.HMACSecret != nil {
		defer resp.HMACSecret.Clear()
	}

	ad, err := ctap.ParseAuthData(resp.AuthData)
	if err != nil {
		return nil, fmt.Errorf("webauthn: parse authenticatorData: %w", err)
	}

	authData := bytes.Clone(resp.AuthData)
	fmtName := resp.Format
	var attStmt any
	switch {
	case opts.Attestation == AttestationNone && opts.Attestation != AttestationEnterprise:
		fmtName = "none"
		attStmt = map[string]any{}
		if ad.Flags&ctap.FlagAT != 0 && len(authData) >= 53 {
			clear(authData[37:53])
		}
	case len(resp.AttStmtRaw) > 0:
		attStmt = resp.AttStmtRaw
	case len(resp.CompoundAttStmt) > 0:
		attStmt = resp.CompoundAttStmt
	case resp.AttStmt != nil:
		attStmt = resp.AttStmt
	default:
		attStmt = map[string]any{}
	}

	attObjBytes, err := cbor.Marshal(struct {
		Fmt      string `cbor:"fmt"`
		AttStmt  any    `cbor:"attStmt"`
		AuthData []byte `cbor:"authData"`
	}{
		Fmt:      fmtName,
		AttStmt:  attStmt,
		AuthData: authData,
	})
	if err != nil {
		return nil, fmt.Errorf("webauthn: marshal attestationObject: %w", err)
	}

	var spkiBytes Base64URL
	var pubAlg int64
	if ad.CredentialPublicKey != nil {
		pubAlg = int64(ad.CredentialPublicKey.Algorithm)
		if cryptoPub, pkErr := ad.CredentialPublicKey.CryptoPublicKey(); pkErr == nil {
			if der, xErr := x509.MarshalPKIXPublicKey(cryptoPub); xErr == nil {
				spkiBytes = Base64URL(der)
			}
		}
	}

	var extOut AuthenticationExtensionsClientOutputs
	if prfRequested {
		hmacEnabled := info.SupportsExtension("hmac-secret")
		if v, ok := ad.Extensions["hmac-secret"].(bool); ok {
			hmacEnabled = v
		}
		prfOut := &PRFOutputs{
			Enabled: hmacEnabled,
		}
		if resp.HMACSecret != nil {
			prfOut.Results = &PRFValues{
				First:  Base64URL(bytes.Clone(resp.HMACSecret.Output1)),
				Second: Base64URL(bytes.Clone(resp.HMACSecret.Output2)),
			}
		}
		extOut.PRF = prfOut
	}
	if opts.Extensions.CredProps {
		extOut.CredProps = &CredPropsOutput{RK: useRK}
	}
	if opts.Extensions.LargeBlob != nil {
		supported := len(resp.LargeBlobKey) > 0
		if v, ok := ad.Extensions["largeBlobKey"].(bool); ok && v {
			supported = true
		}
		extOut.LargeBlob = &LargeBlobOutputs{Supported: &supported}
	}

	transports := append([]string(nil), info.Transports...)
	if len(transports) == 0 {
		switch devInfo.Transport {
		case ctap.TransportHID:
			transports = []string{TransportUSB}
		case ctap.TransportNFC:
			transports = []string{TransportNFC}
		}
	}

	attachment := AttachmentCrossPlatform
	if info.Options["plat"] {
		attachment = AttachmentPlatform
	}

	credID := Base64URL(bytes.Clone(ad.CredentialID))
	return &CreationCredential{
		ID:                      credID.String(),
		RawID:                   credID,
		Type:                    CredentialTypePublicKey,
		AuthenticatorAttachment: attachment,
		Response: AttestationResponse{
			ClientDataJSON:     Base64URL(clientDataJSON),
			AttestationObject:  Base64URL(attObjBytes),
			Transports:         transports,
			AuthenticatorData:  Base64URL(authData),
			PublicKey:          spkiBytes,
			PublicKeyAlgorithm: pubAlg,
		},
		ClientExtensionResults: extOut,
	}, nil
}
