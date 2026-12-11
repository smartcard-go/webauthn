package webauthn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/smartcard-go/ctap"
)

// DeviceInfo describes a discovered FIDO authenticator and its CTAP2 GetInfo metadata.
type DeviceInfo struct {
	Index        int
	Transport    ctap.TransportKind
	Path         string
	Name         string
	Manufacturer string
	VendorID     uint16
	ProductID    uint16
	Serial       string
	Descriptor   ctap.DeviceDescriptor
	Info         *ctap.AuthenticatorInfo
}

// CredentialCandidate describes a discoverable credential presented during account selection.
type CredentialCandidate struct {
	ID          Base64URL
	UserID      Base64URL
	UserName    string
	DisplayName string
	RPID        string
}

// PINPromptInfo provides context to an interactive PIN prompt callback.
type PINPromptInfo struct {
	RPID            string
	Device          DeviceInfo
	Retries         int
	LastAttemptFail bool
	PowerCycleState bool
}

// InteractionHandler handles user-interaction events during WebAuthn operations.
type InteractionHandler interface {
	SelectDevice(ctx context.Context, devices []DeviceInfo) (DeviceInfo, error)
	PromptPIN(ctx context.Context, info PINPromptInfo) ([]byte, error)
	OnTouchRequired(ctx context.Context, device DeviceInfo)
	OnProcessing(ctx context.Context, device DeviceInfo)
	SelectCredential(ctx context.Context, candidates []CredentialCandidate) (CredentialCandidate, error)
}

// Callbacks implements InteractionHandler using optional function callbacks.
type Callbacks struct {
	OnSelectDevice     func(ctx context.Context, devices []DeviceInfo) (DeviceInfo, error)
	OnPromptPIN        func(ctx context.Context, info PINPromptInfo) ([]byte, error)
	OnTouch            func(ctx context.Context, device DeviceInfo)
	OnProcess          func(ctx context.Context, device DeviceInfo)
	OnSelectCredential func(ctx context.Context, candidates []CredentialCandidate) (CredentialCandidate, error)
}

// SelectDevice chooses a security key when multiple devices are connected.
func (c *Callbacks) SelectDevice(ctx context.Context, devices []DeviceInfo) (DeviceInfo, error) {
	if len(devices) == 0 {
		return DeviceInfo{}, ErrNoDevices
	}
	if c != nil && c.OnSelectDevice != nil {
		return c.OnSelectDevice(ctx, devices)
	}
	return devices[0], nil
}

// PromptPIN requests the authenticator's Client PIN from the user.
func (c *Callbacks) PromptPIN(ctx context.Context, info PINPromptInfo) ([]byte, error) {
	if c != nil && c.OnPromptPIN != nil {
		return c.OnPromptPIN(ctx, info)
	}
	return nil, ErrPINRequired
}

// OnTouchRequired notifies the caller that physical user presence (touch) is needed.
func (c *Callbacks) OnTouchRequired(ctx context.Context, device DeviceInfo) {
	if c != nil && c.OnTouch != nil {
		c.OnTouch(ctx, device)
	}
}

// OnProcessing notifies the caller that the authenticator is processing a request.
func (c *Callbacks) OnProcessing(ctx context.Context, device DeviceInfo) {
	if c != nil && c.OnProcess != nil {
		c.OnProcess(ctx, device)
	}
}

// SelectCredential lets the user pick among multiple matching credentials.
func (c *Callbacks) SelectCredential(ctx context.Context, candidates []CredentialCandidate) (CredentialCandidate, error) {
	if len(candidates) == 0 {
		return CredentialCandidate{}, ErrNoCredentials
	}
	if c != nil && c.OnSelectCredential != nil {
		return c.OnSelectCredential(ctx, candidates)
	}
	return candidates[0], nil
}

// ClientOption configures a WebAuthn Client.
type ClientOption func(*Client)

// WithTransport restricts device discovery to a specific CTAP transport ("auto", "hid", "nfc").
func WithTransport(kind ctap.TransportKind) ClientOption {
	return func(c *Client) {
		if kind != "" {
			c.transport = kind
		}
	}
}

// WithDeviceSelector sets a path, serial, name, or index selector for choosing an authenticator.
func WithDeviceSelector(selector string) ClientOption {
	return func(c *Client) {
		c.deviceSelector = selector
	}
}

// WithInteraction registers user interaction callbacks (device selection, PIN, touch, credential pick).
func WithInteraction(h InteractionHandler) ClientOption {
	return func(c *Client) {
		if h != nil {
			c.interaction = h
		}
	}
}

// WithAllowInsecureOrigin allows non-loopback http:// caller origins (intended only for testing).
func WithAllowInsecureOrigin(allow bool) ClientOption {
	return func(c *Client) {
		c.allowInsecureOrigin = allow
	}
}

// Client implements a W3C WebAuthn Level 3 client over CTAP2 and CTAP1/U2F authenticators.
type Client struct {
	transport           ctap.TransportKind
	deviceSelector      string
	interaction         InteractionHandler
	allowInsecureOrigin bool
	directClient        *ctap.Client
}

// New constructs a WebAuthn Client configured with opts.
func New(opts ...ClientOption) *Client {
	c := &Client{
		transport:   ctap.TransportAuto,
		interaction: &Callbacks{},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	return c
}

// NewWithCTAP constructs a WebAuthn Client bound directly to an existing open *ctap.Client.
func NewWithCTAP(ctapClient *ctap.Client, opts ...ClientOption) *Client {
	c := New(opts...)
	c.directClient = ctapClient
	return c
}

// Discover enumerates connected FIDO security keys and populates CTAP2 GetInfo metadata where available.
func (c *Client) Discover(ctx context.Context) ([]DeviceInfo, error) {
	if c.directClient != nil {
		info, _ := c.directClient.GetInfo(ctx)
		return []DeviceInfo{{
			Name: "Direct CTAP Authenticator",
			Info: info,
		}}, nil
	}

	devs, err := ctap.Discover(ctx, ctap.DiscoverOptions{Transport: c.transport})
	if err != nil {
		return nil, err
	}
	out := make([]DeviceInfo, 0, len(devs))
	for _, desc := range devs {
		di := deviceInfoFromDescriptor(desc, nil)
		if dev, openErr := ctap.OpenDescriptor(ctx, desc); openErr == nil {
			if info, infoErr := dev.GetInfo(ctx); infoErr == nil {
				di.Info = info
			}
			_ = dev.Close()
		}
		out = append(out, di)
	}
	return out, nil
}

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

func (c *Client) openSelectedDevice(ctx context.Context) (*ctap.Client, DeviceInfo, func(), error) {
	if c.directClient != nil {
		info, _ := c.directClient.GetInfo(ctx)
		return c.directClient, DeviceInfo{
			Name: "Direct CTAP Authenticator",
			Info: info,
		}, func() {}, nil
	}

	devs, err := ctap.Discover(ctx, ctap.DiscoverOptions{Transport: c.transport})
	if err != nil {
		return nil, DeviceInfo{}, func() {}, err
	}
	if len(devs) == 0 {
		return nil, DeviceInfo{}, func() {}, ErrNoDevices
	}

	var chosen ctap.DeviceDescriptor
	if c.deviceSelector != "" {
		sel, err := ctap.SelectDevice(devs, c.deviceSelector)
		if err != nil {
			return nil, DeviceInfo{}, func() {}, err
		}
		chosen = sel
	} else if len(devs) == 1 {
		chosen = devs[0]
	} else {
		infos := make([]DeviceInfo, 0, len(devs))
		for _, desc := range devs {
			di := deviceInfoFromDescriptor(desc, nil)
			if dev, openErr := ctap.OpenDescriptor(ctx, desc); openErr == nil {
				if info, infoErr := dev.GetInfo(ctx); infoErr == nil {
					di.Info = info
				}
				_ = dev.Close()
			}
			infos = append(infos, di)
		}
		selected, selErr := c.interaction.SelectDevice(ctx, infos)
		if selErr != nil {
			return nil, DeviceInfo{}, func() {}, selErr
		}
		chosen = selected.Descriptor
	}

	var mu sync.RWMutex
	devInfo := deviceInfoFromDescriptor(chosen, nil)
	keepAlive := func(status ctap.KeepAliveStatus) {
		mu.RLock()
		snapshot := devInfo
		mu.RUnlock()
		switch status {
		case ctap.KeepAliveUPNeeded:
			c.interaction.OnTouchRequired(ctx, snapshot)
		case ctap.KeepAliveProcessing:
			c.interaction.OnProcessing(ctx, snapshot)
		}
	}

	dev, err := ctap.OpenDescriptor(ctx, chosen, ctap.WithKeepAlive(keepAlive))
	if err != nil {
		return nil, DeviceInfo{}, func() {}, err
	}

	info, infoErr := dev.GetInfo(ctx)
	if infoErr == nil {
		mu.Lock()
		devInfo.Info = info
		mu.Unlock()
	}

	cleanup := func() {
		_ = dev.Close()
	}
	mu.RLock()
	snapshot := devInfo
	mu.RUnlock()
	return dev, snapshot, cleanup, nil
}

func (c *Client) resolveUserVerification(
	ctx context.Context,
	dev *ctap.Client,
	devInfo DeviceInfo,
	info *ctap.AuthenticatorInfo,
	rpID string,
	uvPref string,
	perms uint8,
) (*ctap.PINToken, bool, error) {
	alwaysUV := info.Options["alwaysUv"]
	uvCapable := info.Options["uv"]
	clientPinSet := info.Options["clientPin"]
	needLargeBlobWrite := perms&ctap.PermLargeBlobWrite != 0

	if uvPref == UserVerificationDiscouraged && !alwaysUV && !needLargeBlobWrite {
		return nil, false, nil
	}

	// Prefer built-in UV (e.g. biometric) when available.
	if uvCapable {
		if len(info.PinUvAuthProtocols) > 0 {
			tok, err := dev.GetUVToken(ctx, perms, rpID)
			if err == nil {
				return tok, false, nil
			}
			// If UV failed/blocked and clientPin isn't set, decide whether to fail.
			if !clientPinSet {
				if uvPref == UserVerificationRequired || alwaysUV || needLargeBlobWrite {
					return nil, false, mapCTAPError(err)
				}
				return nil, false, nil
			}
		} else if !needLargeBlobWrite {
			return nil, true, nil
		}
	}

	if clientPinSet {
		tok, err := c.promptAndGetPINToken(ctx, dev, devInfo, rpID, perms)
		if err != nil {
			if errors.Is(err, ErrPINRequired) && uvPref != UserVerificationRequired && !alwaysUV && !needLargeBlobWrite {
				return nil, false, nil
			}
			return nil, false, err
		}
		return tok, false, nil
	}

	if uvPref == UserVerificationRequired || alwaysUV || needLargeBlobWrite {
		return nil, false, ErrPINRequired
	}
	return nil, false, nil
}

func (c *Client) promptAndGetPINToken(
	ctx context.Context,
	dev *ctap.Client,
	devInfo DeviceInfo,
	rpID string,
	perms uint8,
) (*ctap.PINToken, error) {
	retries, powerCycle, err := dev.GetPINRetries(ctx)
	if err != nil {
		retries = -1
	}

	for attempt := 0; ; attempt++ {
		pin, promptErr := c.interaction.PromptPIN(ctx, PINPromptInfo{
			RPID:            rpID,
			Device:          devInfo,
			Retries:         retries,
			LastAttemptFail: attempt > 0,
			PowerCycleState: powerCycle,
		})
		if promptErr != nil {
			return nil, promptErr
		}
		if len(pin) == 0 {
			return nil, ErrPINRequired
		}

		pinCopy := bytes.Clone(pin)
		clear(pin)
		tok, tokErr := dev.GetPINToken(ctx, pinCopy, perms, rpID)
		clear(pinCopy)
		if tokErr == nil {
			return tok, nil
		}

		if isCTAPStatus(tokErr, ctap.StatusPINBlocked) || isCTAPStatus(tokErr, ctap.StatusPINAuthBlocked) {
			return nil, fmt.Errorf("%w: %w", ErrPINLocked, tokErr)
		}
		if isCTAPStatus(tokErr, ctap.StatusPINInvalid) {
			retries, powerCycle, err = dev.GetPINRetries(ctx)
			if err != nil {
				retries = -1
			}
			continue
		}
		return nil, mapCTAPError(tokErr)
	}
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

func deviceInfoFromDescriptor(desc ctap.DeviceDescriptor, info *ctap.AuthenticatorInfo) DeviceInfo {
	return DeviceInfo{
		Index:        desc.Index,
		Transport:    desc.Transport,
		Path:         desc.Path,
		Name:         desc.Name,
		Manufacturer: desc.Manufacturer,
		VendorID:     desc.VendorID,
		ProductID:    desc.ProductID,
		Serial:       desc.Serial,
		Descriptor:   desc,
		Info:         info,
	}
}

func hasCTAP2Version(info *ctap.AuthenticatorInfo) bool {
	if info == nil {
		return false
	}
	return info.SupportsCTAP20() || info.SupportsCTAP21Pre() || info.SupportsCTAP21() || info.SupportsCTAP22() || info.SupportsCTAP23()
}

func hmacInputEqual(a, b *ctap.HMACSecretInput) bool {
	if a == nil || b == nil {
		return a == b
	}
	return bytes.Equal(a.Salt1, b.Salt1) && bytes.Equal(a.Salt2, b.Salt2)
}

func isCTAPStatus(err error, code byte) bool {
	var se ctap.StatusError
	return errors.As(err, &se) && byte(se) == code
}

func mapCTAPError(err error) error {
	if err == nil {
		return nil
	}
	var se ctap.StatusError
	if errors.As(err, &se) {
		switch byte(se) {
		case ctap.StatusNoCredentials:
			return fmt.Errorf("%w: %w", ErrNoCredentials, err)
		case ctap.StatusKeepAliveCancel, ctap.StatusOperationDenied:
			return fmt.Errorf("%w: %w", ErrCancelled, err)
		case ctap.StatusPINRequired:
			return fmt.Errorf("%w: %w", ErrPINRequired, err)
		case ctap.StatusPINBlocked, ctap.StatusPINAuthBlocked:
			return fmt.Errorf("%w: %w", ErrPINLocked, err)
		case ctap.StatusUnsupportedAlgorithm, ctap.StatusUnsupportedOption:
			return fmt.Errorf("%w: %w", ErrNotSupported, err)
		}
	}
	if errors.Is(err, ctap.ErrNotFound) {
		return fmt.Errorf("%w: %w", ErrNoDevices, err)
	}
	if errors.Is(err, context.Canceled) {
		return fmt.Errorf("%w: %w", ErrCancelled, err)
	}
	return err
}

func withOptionalTimeout(ctx context.Context, timeoutMS int) (context.Context, context.CancelFunc) {
	if timeoutMS <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, time.Duration(timeoutMS)*time.Millisecond)
}
