package webauthn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"

	"github.com/smartcard-go/ctap"
)

// Get performs WebAuthn assertion (navigator.credentials.get) against an authenticator.
func (c *Client) Get(ctx context.Context, origin string, opts RequestOptions) (*AssertionCredential, error) {
	if len(opts.Challenge) == 0 {
		return nil, fmt.Errorf("%w: challenge must not be empty", ErrInvalidClientData)
	}
	if opts.Extensions.LargeBlob != nil && opts.Extensions.LargeBlob.Read && len(opts.Extensions.LargeBlob.Write) > 0 {
		return nil, fmt.Errorf("%w: largeBlob read and write cannot both be requested", ErrNotSupported)
	}

	ctx, cancel := withOptionalTimeout(ctx, opts.Timeout)
	defer cancel()

	rpID, canonicalOrigin, err := ValidateOriginAndRPID(origin, opts.RPID, c.allowInsecureOrigin)
	if err != nil {
		return nil, err
	}
	if opts.Extensions.AppID != "" {
		if err := ValidateAppID(opts.Extensions.AppID, canonicalOrigin, rpID, c.allowInsecureOrigin); err != nil {
			return nil, err
		}
	}

	clientData := CollectedClientData{
		Type:        ClientDataTypeGet,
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
	prfEvalRequested := opts.Extensions.PRF != nil &&
		(opts.Extensions.PRF.Eval != nil || len(opts.Extensions.PRF.EvalByCredential) > 0)

	// Pure U2F / CTAP1-only fallback when CTAP2 GetInfo is unavailable or only U2F_V2 is supported.
	if info == nil || !hasCTAP2Version(info) {
		if opts.Extensions.AppID != "" && len(opts.AllowCredentials) > 0 {
			return c.getViaU2F(ctx, dev, devInfo, clientDataJSON, clientDataHash, opts.Extensions.AppID, opts.AllowCredentials)
		}
		if prfEvalRequested {
			return nil, ErrPRFUnsupported
		}
		return nil, fmt.Errorf("%w: authenticator does not support CTAP2", ErrNotSupported)
	}

	if prfEvalRequested && !info.SupportsExtension("hmac-secret") {
		return nil, ErrPRFUnsupported
	}

	uvPref := UserVerificationPreferred
	if opts.UserVerification != "" {
		uvPref = opts.UserVerification
	}

	perms := ctap.PermGetAssertion
	if opts.Extensions.LargeBlob != nil && len(opts.Extensions.LargeBlob.Write) > 0 {
		perms |= ctap.PermLargeBlobWrite
	}

	pinTok, useUVOption, err := c.resolveUserVerification(ctx, dev, devInfo, info, rpID, uvPref, perms)
	if err != nil {
		return nil, err
	}
	if pinTok != nil {
		defer pinTok.Clear()
	}

	allowList := make([]ctap.CredentialDescriptor, 0, len(opts.AllowCredentials))
	for _, d := range opts.AllowCredentials {
		typ := d.Type
		if typ == "" {
			typ = CredentialTypePublicKey
		}
		allowList = append(allowList, ctap.CredentialDescriptor{
			Type:       typ,
			ID:         bytes.Clone(d.ID),
			Transports: append([]string(nil), d.Transports...),
		})
	}

	var hintCredID []byte
	if len(opts.AllowCredentials) == 1 {
		hintCredID = opts.AllowCredentials[0].ID
	} else if len(opts.AllowCredentials) > 1 && opts.Extensions.PRF != nil && len(opts.Extensions.PRF.EvalByCredential) > 0 {
		if matched, ok := c.preflightAllowList(ctx, dev, rpID, clientDataHash[:], allowList, pinTok); ok {
			hintCredID = matched
		}
	}

	var hmacIn *ctap.HMACSecretInput
	if prfEvalRequested {
		hmacIn, err = ResolvePRFInputs(opts.Extensions.PRF, hintCredID)
		if err != nil {
			return nil, err
		}
		if hmacIn != nil {
			defer func() {
				clear(hmacIn.Salt1)
				clear(hmacIn.Salt2)
			}()
		}
	}

	req := ctap.GetAssertionRequest{
		RPID:           rpID,
		ClientDataHash: clientDataHash[:],
		AllowList:      allowList,
		Extensions:     map[string]any{},
		Options: map[string]bool{
			"up": true,
		},
		PinToken:   pinTok,
		HMACSecret: hmacIn,
	}
	if useUVOption {
		req.Options["uv"] = true
	}
	if opts.Extensions.LargeBlob != nil && (opts.Extensions.LargeBlob.Read || len(opts.Extensions.LargeBlob.Write) > 0) {
		if info.Options["largeBlobs"] || info.SupportsExtension("largeBlobKey") {
			req.Extensions["largeBlobKey"] = true
		}
	}
	if len(req.Extensions) == 0 {
		req.Extensions = nil
	}

	c.interaction.OnTouchRequired(ctx, devInfo)
	assertions, err := dev.GetAssertion(ctx, req)
	if err != nil {
		// U2F appid fallback when CTAP2 finds no matching credentials on an AppID-migrated credential.
		if isCTAPStatus(err, ctap.StatusNoCredentials) && opts.Extensions.AppID != "" && info.SupportsCTAP1() && len(opts.AllowCredentials) > 0 {
			return c.getViaU2F(ctx, dev, devInfo, clientDataJSON, clientDataHash, opts.Extensions.AppID, opts.AllowCredentials)
		}
		return nil, mapCTAPError(err)
	}
	if len(assertions) == 0 {
		return nil, ErrNoCredentials
	}

	chosen := assertions[0]
	if len(assertions) > 1 {
		candidates := make([]CredentialCandidate, len(assertions))
		for i, a := range assertions {
			cand := CredentialCandidate{RPID: rpID}
			if a.Credential != nil {
				cand.ID = Base64URL(bytes.Clone(a.Credential.ID))
			}
			if a.User != nil {
				cand.UserID = Base64URL(bytes.Clone(a.User.ID))
				cand.UserName = a.User.Name
				cand.DisplayName = a.User.DisplayName
			}
			candidates[i] = cand
		}
		selected, selErr := c.interaction.SelectCredential(ctx, candidates)
		if selErr != nil {
			return nil, selErr
		}
		found := false
		for i, a := range assertions {
			if a.Credential != nil && bytes.Equal(a.Credential.ID, selected.ID) {
				chosen = a
				found = true
				break
			}
			if len(selected.ID) == 0 && i == 0 {
				chosen = a
				found = true
				break
			}
		}
		if !found {
			return nil, ErrNoCredentials
		}
	}
	for i := range assertions {
		if assertions[i].HMACSecret != nil && assertions[i].HMACSecret != chosen.HMACSecret {
			assertions[i].HMACSecret.Clear()
		}
	}

	// For discoverable assertions (empty allowList) where evalByCredential specifies a different
	// salt specifically for the chosen credential ID, re-run targeted to that credential.
	if prfEvalRequested && len(opts.AllowCredentials) == 0 && len(opts.Extensions.PRF.EvalByCredential) > 0 && chosen.Credential != nil {
		specificIn, spErr := ResolvePRFInputs(opts.Extensions.PRF, chosen.Credential.ID)
		if spErr != nil {
			if chosen.HMACSecret != nil {
				chosen.HMACSecret.Clear()
			}
			return nil, spErr
		}
		if specificIn != nil && !hmacInputEqual(specificIn, hmacIn) {
			defer func() {
				clear(specificIn.Salt1)
				clear(specificIn.Salt2)
			}()
			if chosen.HMACSecret != nil {
				chosen.HMACSecret.Clear()
			}
			targetedReq := req
			targetedReq.AllowList = []ctap.CredentialDescriptor{*chosen.Credential}
			targetedReq.HMACSecret = specificIn
			targetedAssertions, tErr := dev.GetAssertion(ctx, targetedReq)
			if tErr != nil {
				return nil, mapCTAPError(tErr)
			}
			if len(targetedAssertions) == 0 {
				return nil, ErrNoCredentials
			}
			chosen = targetedAssertions[0]
		}
	}

	if chosen.HMACSecret != nil {
		defer chosen.HMACSecret.Clear()
	}

	var credID []byte
	if chosen.Credential != nil && len(chosen.Credential.ID) > 0 {
		credID = bytes.Clone(chosen.Credential.ID)
	} else if len(opts.AllowCredentials) == 1 {
		credID = bytes.Clone(opts.AllowCredentials[0].ID)
	}

	var userHandle Base64URL
	if chosen.User != nil && len(chosen.User.ID) > 0 {
		userHandle = Base64URL(bytes.Clone(chosen.User.ID))
	}

	var extOut AuthenticationExtensionsClientOutputs
	if chosen.HMACSecret != nil {
		extOut.PRF = &PRFOutputs{
			Enabled: true,
			Results: &PRFValues{
				First:  Base64URL(bytes.Clone(chosen.HMACSecret.Output1)),
				Second: Base64URL(bytes.Clone(chosen.HMACSecret.Output2)),
			},
		}
	}

	if opts.Extensions.LargeBlob != nil {
		lbOut := &LargeBlobOutputs{}
		if opts.Extensions.LargeBlob.Read && len(chosen.LargeBlobKey) > 0 {
			blob, lbErr := dev.GetLargeBlobForKey(ctx, chosen.LargeBlobKey)
			if lbErr == nil {
				lbOut.Blob = Base64URL(blob)
			}
		}
		if len(opts.Extensions.LargeBlob.Write) > 0 {
			written := false
			if len(chosen.LargeBlobKey) > 0 {
				if lbErr := dev.SetLargeBlobForKey(ctx, pinTok, chosen.LargeBlobKey, opts.Extensions.LargeBlob.Write); lbErr == nil {
					written = true
				}
			}
			lbOut.Written = &written
		}
		extOut.LargeBlob = lbOut
	}

	if opts.Extensions.AppID != "" {
		appUsed := false
		extOut.AppID = &appUsed
	}

	attachment := AttachmentCrossPlatform
	if info.Options["plat"] {
		attachment = AttachmentPlatform
	}

	idEnc := Base64URL(credID)
	return &AssertionCredential{
		ID:                      idEnc.String(),
		RawID:                   idEnc,
		Type:                    CredentialTypePublicKey,
		AuthenticatorAttachment: attachment,
		Response: AssertionResponse{
			ClientDataJSON:    Base64URL(clientDataJSON),
			AuthenticatorData: Base64URL(bytes.Clone(chosen.AuthData)),
			Signature:         Base64URL(bytes.Clone(chosen.Signature)),
			UserHandle:        userHandle,
		},
		ClientExtensionResults: extOut,
	}, nil
}

func (c *Client) preflightAllowList(
	ctx context.Context,
	dev *ctap.Client,
	rpID string,
	clientDataHash []byte,
	allowList []ctap.CredentialDescriptor,
	pinTok *ctap.PINToken,
) ([]byte, bool) {
	assertions, err := dev.GetAssertion(ctx, ctap.GetAssertionRequest{
		RPID:           rpID,
		ClientDataHash: clientDataHash,
		AllowList:      allowList,
		Options:        map[string]bool{"up": false},
		PinToken:       pinTok,
	})
	if err != nil || len(assertions) == 0 || assertions[0].Credential == nil {
		return nil, false
	}
	return bytes.Clone(assertions[0].Credential.ID), true
}

func (c *Client) getViaU2F(
	ctx context.Context,
	dev *ctap.Client,
	devInfo DeviceInfo,
	clientDataJSON []byte,
	clientDataHash [32]byte,
	appID string,
	allowCredentials []CredentialDescriptor,
) (*AssertionCredential, error) {
	appParam := sha256.Sum256([]byte(appID))
	var matchedCred []byte
	for _, cred := range allowCredentials {
		if len(cred.ID) == 0 {
			continue
		}
		_, err := dev.U2FAuthenticate(ctx, ctap.U2FControlCheckOnly, clientDataHash, appParam, cred.ID)
		if err == nil || errors.Is(err, ctap.ErrU2FUserPresenceRequired) {
			matchedCred = bytes.Clone(cred.ID)
			break
		}
	}
	if len(matchedCred) == 0 {
		return nil, ErrNoCredentials
	}

	c.interaction.OnTouchRequired(ctx, devInfo)
	u2fResp, err := dev.U2FAuthenticate(ctx, ctap.U2FControlEnforceUP, clientDataHash, appParam, matchedCred)
	if err != nil {
		return nil, mapCTAPError(err)
	}

	var authData [37]byte
	copy(authData[:32], appParam[:])
	if u2fResp.UserPresence&0x01 != 0 {
		authData[32] = ctap.FlagUP
	}
	binary.BigEndian.PutUint32(authData[33:37], u2fResp.Counter)

	appUsed := true
	idEnc := Base64URL(matchedCred)
	return &AssertionCredential{
		ID:                      idEnc.String(),
		RawID:                   idEnc,
		Type:                    CredentialTypePublicKey,
		AuthenticatorAttachment: AttachmentCrossPlatform,
		Response: AssertionResponse{
			ClientDataJSON:    Base64URL(clientDataJSON),
			AuthenticatorData: Base64URL(authData[:]),
			Signature:         Base64URL(bytes.Clone(u2fResp.Signature)),
		},
		ClientExtensionResults: AuthenticationExtensionsClientOutputs{
			AppID: &appUsed,
		},
	}, nil
}

func hmacInputEqual(a, b *ctap.HMACSecretInput) bool {
	if a == nil || b == nil {
		return a == b
	}
	return bytes.Equal(a.Salt1, b.Salt1) && bytes.Equal(a.Salt2, b.Salt2)
}
