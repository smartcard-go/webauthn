package webauthn_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	jsonv2 "encoding/json/v2"
	"errors"
	"math/big"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/smartcard-go/ctap"
	"github.com/smartcard-go/ctap/ctaptest"
	"github.com/smartcard-go/hid"
	"github.com/smartcard-go/hid/hidtest"
	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/webauthn"
)

type transportSetup struct {
	name      string
	transport ctap.TransportKind
	attach    func(t *testing.T, auth *ctaptest.Authenticator)
}

func bothTransports() []transportSetup {
	return []transportSetup{
		{
			name:      "hid",
			transport: ctap.TransportHID,
			attach: func(t *testing.T, auth *ctaptest.Authenticator) {
				t.Helper()
				svc := hidtest.Use(t)
				svc.AddDevice(hid.DeviceInfo{
					Path:            "hid://virtual-fido-1",
					VendorID:        0x1050,
					ProductID:       0x0407,
					UsagePage:       0xF1D0,
					Usage:           0x01,
					Manufacturer:    "Smartcard-Go",
					Product:         "Virtual Security Key HID",
					Serial:          "HID-0001",
					InputReportLen:  64,
					OutputReportLen: 64,
				}, auth.HIDHandler())
			},
		},
		{
			name:      "nfc",
			transport: ctap.TransportNFC,
			attach: func(t *testing.T, auth *ctaptest.Authenticator) {
				t.Helper()
				svc := pcsctest.Use(t)
				svc.AddReader("Virtual NFC FIDO Reader 0", &pcsctest.Card{
					ATR:     pcsc.ATR("\x3B\x8F\x80\x01"),
					Respond: auth.ISO7816Responder(),
				})
			},
		},
	}
}

func TestDiscoverAndAlgorithmsOverHIDAndNFC(t *testing.T) {
	algs := []struct {
		name string
		alg  int64
	}{
		{name: "ES256", alg: ctap.COSEAlgES256},
		{name: "EdDSA", alg: ctap.COSEAlgEdDSA},
		{name: "ML-DSA-65", alg: ctap.COSEAlgMLDSA65},
	}

	for _, tr := range bothTransports() {
		t.Run(tr.name, func(t *testing.T) {
			for _, algCase := range algs {
				t.Run(algCase.name, func(t *testing.T) {
					auth := ctaptest.New()
					tr.attach(t, auth)

					var touches atomic.Int32
					client := webauthn.New(
						webauthn.WithTransport(tr.transport),
						webauthn.WithInteraction(&webauthn.Callbacks{
							OnTouch: func(context.Context, webauthn.DeviceInfo) {
								touches.Add(1)
							},
						}),
					)
					devs, err := client.Discover(t.Context())
					if err != nil {
						t.Fatalf("Discover: %v", err)
					}
					if len(devs) != 1 {
						t.Fatalf("Discover got %d devices, want 1", len(devs))
					}
					if devs[0].Info == nil || !devs[0].Info.SupportsExtension("hmac-secret") {
						t.Fatalf("expected hmac-secret support in GetInfo")
					}

					origin := "https://vault.example.com"
					rpID := "example.com"
					createChallenge := []byte("create-challenge-32-bytes-123456")
					created, err := client.Create(t.Context(), origin, webauthn.CreationOptions{
						RP:   webauthn.RelyingPartyEntity{ID: rpID, Name: "Example"},
						User: webauthn.UserEntity{ID: []byte("user-1"), Name: "alice@example.com", DisplayName: "Alice"},
						Challenge: createChallenge,
						PubKeyCredParams: []webauthn.CredentialParameter{
							{Type: webauthn.CredentialTypePublicKey, Alg: algCase.alg},
						},
						AuthenticatorSelection: &webauthn.AuthenticatorSelection{
							ResidentKey:      webauthn.ResidentKeyRequired,
							UserVerification: webauthn.UserVerificationDiscouraged,
						},
						Attestation: webauthn.AttestationDirect,
						Extensions: webauthn.AuthenticationExtensionsClientInputs{
							CredProps: true,
							PRF:       &webauthn.PRFInputs{},
						},
					})
					if err != nil {
						t.Fatalf("Create(%s): %v", algCase.name, err)
					}

					if created.ClientExtensionResults.CredProps == nil || !created.ClientExtensionResults.CredProps.RK {
						t.Fatalf("expected credProps.rk=true, got %+v", created.ClientExtensionResults.CredProps)
					}
					if created.ClientExtensionResults.PRF == nil || !created.ClientExtensionResults.PRF.Enabled {
						t.Fatalf("expected prf.enabled=true, got %+v", created.ClientExtensionResults.PRF)
					}
					if created.Response.PublicKeyAlgorithm != algCase.alg {
						t.Fatalf("PublicKeyAlgorithm = %d, want %d", created.Response.PublicKeyAlgorithm, algCase.alg)
					}
					if algCase.alg != ctap.COSEAlgMLDSA65 && len(created.Response.PublicKey) == 0 {
						t.Fatalf("expected SPKI publicKey bytes for %s", algCase.name)
					}

					regVerified, err := webauthn.VerifyRegistration(created.ForRelyingParty(), webauthn.VerifyOptions{
						ExpectedOrigin:    origin,
						ExpectedRPID:      rpID,
						ExpectedChallenge: createChallenge,
					})
					if err != nil {
						t.Fatalf("VerifyRegistration(%s): %v", algCase.name, err)
					}
					if regVerified.CredentialPublicKey.Algorithm != int(algCase.alg) {
						t.Fatalf("verified COSE alg = %d, want %d", regVerified.CredentialPublicKey.Algorithm, algCase.alg)
					}

					getChallenge := []byte("assert-challenge-32-bytes-abcdef")
					assertion, err := client.Get(t.Context(), origin, webauthn.RequestOptions{
						Challenge: getChallenge,
						RPID:      rpID,
						AllowCredentials: []webauthn.CredentialDescriptor{
							{Type: webauthn.CredentialTypePublicKey, ID: created.RawID},
						},
						UserVerification: webauthn.UserVerificationDiscouraged,
					})
					if err != nil {
						t.Fatalf("Get(%s): %v", algCase.name, err)
					}

					authVerified, err := webauthn.VerifyAuthentication(assertion.ForRelyingParty(), regVerified.CredentialPublicKey, webauthn.VerifyOptions{
						ExpectedOrigin:    origin,
						ExpectedRPID:      rpID,
						ExpectedChallenge: getChallenge,
					})
					if err != nil {
						t.Fatalf("VerifyAuthentication(%s): %v", algCase.name, err)
					}
					if !authVerified.UserPresent {
						t.Fatal("expected UserPresent=true")
					}
					if authVerified.SignCountCloned {
						t.Fatalf("did not expect SignCountCloned on initial auth")
					}

					// Subsequent assertion with higher signCount advances cleanly; replaying older signCount flags clone warning.
					getChallenge2 := []byte("assert-challenge-second-32-bytes")
					assertion2, err := client.Get(t.Context(), origin, webauthn.RequestOptions{
						Challenge: getChallenge2,
						RPID:      rpID,
						AllowCredentials: []webauthn.CredentialDescriptor{
							{Type: webauthn.CredentialTypePublicKey, ID: created.RawID},
						},
						UserVerification: webauthn.UserVerificationDiscouraged,
					})
					if err != nil {
						t.Fatalf("Get2: %v", err)
					}
					authVerified2, err := webauthn.VerifyAuthentication(assertion2, regVerified.CredentialPublicKey, webauthn.VerifyOptions{
						ExpectedOrigin:    origin,
						ExpectedRPID:      rpID,
						ExpectedChallenge: getChallenge2,
						StoredSignCount:   authVerified.SignCount,
					})
					if err != nil {
						t.Fatalf("VerifyAuthentication2: %v", err)
					}
					if authVerified2.SignCountCloned {
						t.Fatalf("expected non-cloned when signCount %d > %d", authVerified2.SignCount, authVerified.SignCount)
					}

					clonedCheck, err := webauthn.VerifyAuthentication(assertion2, regVerified.CredentialPublicKey, webauthn.VerifyOptions{
						ExpectedOrigin:    origin,
						ExpectedRPID:      rpID,
						ExpectedChallenge: getChallenge2,
						StoredSignCount:   authVerified2.SignCount, // same signCount -> cloned indicator
					})
					if err != nil {
						t.Fatalf("VerifyAuthentication clone warning mode: %v", err)
					}
					if !clonedCheck.SignCountCloned {
						t.Fatal("expected SignCountCloned=true when signCount does not advance")
					}
					if _, err := webauthn.VerifyAuthentication(assertion2, regVerified.CredentialPublicKey, webauthn.VerifyOptions{
						ExpectedOrigin:        origin,
						ExpectedRPID:          rpID,
						ExpectedChallenge:     getChallenge2,
						StoredSignCount:       authVerified2.SignCount,
						RejectClonedSignCount: true,
					}); !errors.Is(err, webauthn.ErrInvalidAssertion) {
						t.Fatalf("expected ErrInvalidAssertion when RejectClonedSignCount=true, got %v", err)
					}
					if gotTouches := touches.Load(); gotTouches < 2 {
						t.Fatalf("OnTouch count = %d, want >= 2 (Create + Get)", gotTouches)
					}
				})
			}
		})
	}
}

func TestAttestationNoneAnonymizesAndVerifies(t *testing.T) {
	auth := ctaptest.New()
	bothTransports()[0].attach(t, auth)

	client := webauthn.New(webauthn.WithTransport(ctap.TransportHID))
	challenge := []byte("none-attestation-challenge-12345")
	created, err := client.Create(t.Context(), "https://app.example.test", webauthn.CreationOptions{
		RP:          webauthn.RelyingPartyEntity{ID: "app.example.test", Name: "App"},
		User:        webauthn.UserEntity{ID: []byte("u1"), Name: "u1", DisplayName: "U1"},
		Challenge:   challenge,
		Attestation: webauthn.AttestationNone,
	})
	if err != nil {
		t.Fatalf("Create(none): %v", err)
	}

	var decodedAtt struct {
		Fmt string `cbor:"fmt"`
	}
	if err := cbor.Unmarshal(created.Response.AttestationObject, &decodedAtt); err != nil {
		t.Fatalf("unmarshal attObj: %v", err)
	}
	if decodedAtt.Fmt != "none" {
		t.Fatalf("attObj fmt = %q, want \"none\"", decodedAtt.Fmt)
	}

	verified, err := webauthn.VerifyRegistration(created, webauthn.VerifyOptions{
		ExpectedOrigin:    "https://app.example.test",
		ExpectedRPID:      "app.example.test",
		ExpectedChallenge: challenge,
	})
	if err != nil {
		t.Fatalf("VerifyRegistration(none): %v", err)
	}
	if verified.Attestation.Type != "none" {
		t.Fatalf("Attestation.Type = %q, want \"none\"", verified.Attestation.Type)
	}
	for _, b := range verified.AAGUID {
		if b != 0 {
			t.Fatalf("expected zeroed AAGUID for none attestation, got %x", verified.AAGUID)
		}
	}
}

func TestPRFFlowsEvalByCredentialStrippingAndClear(t *testing.T) {
	auth := ctaptest.New()
	bothTransports()[0].attach(t, auth)
	client := webauthn.New(webauthn.WithTransport(ctap.TransportHID))

	origin := "https://vault.bitwarden.test"
	rpID := "vault.bitwarden.test"

	cred1, err := client.Create(t.Context(), origin, webauthn.CreationOptions{
		RP:        webauthn.RelyingPartyEntity{ID: rpID, Name: "Vault"},
		User:      webauthn.UserEntity{ID: []byte("user-a"), Name: "alice", DisplayName: "Alice"},
		Challenge: []byte("c1-challenge-1234567890"),
		Extensions: webauthn.AuthenticationExtensionsClientInputs{
			PRF: &webauthn.PRFInputs{
				Eval: &webauthn.PRFValues{First: []byte("create-salt-1")},
			},
		},
	})
	if err != nil {
		t.Fatalf("Create cred1: %v", err)
	}

	cred2, err := client.Create(t.Context(), origin, webauthn.CreationOptions{
		RP:        webauthn.RelyingPartyEntity{ID: rpID, Name: "Vault"},
		User:      webauthn.UserEntity{ID: []byte("user-b"), Name: "bob", DisplayName: "Bob"},
		Challenge: []byte("c2-challenge-1234567890"),
		Extensions: webauthn.AuthenticationExtensionsClientInputs{
			PRF: &webauthn.PRFInputs{},
		},
	})
	if err != nil {
		t.Fatalf("Create cred2: %v", err)
	}

	// Verify ForRelyingParty on Create strips any Results while keeping Enabled=true.
	rpCreateCopy := cred1.ForRelyingParty()
	if rpCreateCopy.ClientExtensionResults.PRF == nil || !rpCreateCopy.ClientExtensionResults.PRF.Enabled {
		t.Fatalf("expected Enabled=true preserved in ForRelyingParty create copy")
	}
	if rpCreateCopy.ClientExtensionResults.PRF.Results != nil {
		t.Fatalf("expected PRF Results stripped in ForRelyingParty create copy")
	}

	// Assert with both credentials allowed and distinct evalByCredential inputs.
	saltA := []byte("cred-specific-first-A")
	saltA2 := []byte("cred-specific-second-A")
	assertA, err := client.Get(t.Context(), origin, webauthn.RequestOptions{
		Challenge: []byte("get-challenge-a"),
		RPID:      rpID,
		AllowCredentials: []webauthn.CredentialDescriptor{
			{Type: webauthn.CredentialTypePublicKey, ID: cred2.RawID},
			{Type: webauthn.CredentialTypePublicKey, ID: cred1.RawID},
		},
		Extensions: webauthn.AuthenticationExtensionsClientInputs{
			PRF: &webauthn.PRFInputs{
				Eval: &webauthn.PRFValues{First: []byte("fallback-eval")},
				EvalByCredential: map[string]webauthn.PRFValues{
					cred2.ID: {First: []byte("salt-for-2")},
					cred1.ID: {First: saltA, Second: saltA2},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("Get multi-allow evalByCredential: %v", err)
	}
	if assertA.ClientExtensionResults.PRF == nil || assertA.ClientExtensionResults.PRF.Results == nil {
		t.Fatalf("expected non-nil PRF results")
	}
	firstOut := append([]byte(nil), assertA.ClientExtensionResults.PRF.Results.First...)
	secondOut := append([]byte(nil), assertA.ClientExtensionResults.PRF.Results.Second...)
	if len(firstOut) != 32 || len(secondOut) != 32 {
		t.Fatalf("expected 32-byte PRF outputs, got %d / %d", len(firstOut), len(secondOut))
	}
	if bytes.Equal(firstOut, secondOut) {
		t.Fatal("expected distinct first and second PRF outputs")
	}

	// Targeted Get with cred1 ID only (Wait: verify determinism with matching ID selected out of AllowCredentials vs direct).
	var gotEvalForSelected []byte
	for _, cid := range [][]byte{assertA.RawID} {
		direct, dErr := client.Get(t.Context(), origin, webauthn.RequestOptions{
			Challenge: []byte("get-challenge-direct"),
			RPID:      rpID,
			AllowCredentials: []webauthn.CredentialDescriptor{
				{Type: webauthn.CredentialTypePublicKey, ID: cid},
			},
			Extensions: webauthn.AuthenticationExtensionsClientInputs{
				PRF: &webauthn.PRFInputs{
					Eval: &webauthn.PRFValues{First: []byte("fallback-eval")},
					EvalByCredential: map[string]webauthn.PRFValues{
						cred2.ID: {First: []byte("salt-for-2")},
						cred1.ID: {First: saltA, Second: saltA2},
					},
				},
			},
		})
		if dErr != nil {
			t.Fatalf("direct Get: %v", dErr)
		}
		gotEvalForSelected = direct.ClientExtensionResults.PRF.Results.First
		if !bytes.Equal(gotEvalForSelected, firstOut) {
			t.Fatalf("PRF evalByCredential output not deterministic across calls")
		}
	}

	// Verify ForRelyingParty strips Results on AssertionCredential while keeping Enabled.
	rpAssertCopy := assertA.ForRelyingParty()
	if rpAssertCopy.ClientExtensionResults.PRF == nil || !rpAssertCopy.ClientExtensionResults.PRF.Enabled {
		t.Fatalf("expected Enabled preserved in ForRelyingParty assertion copy")
	}
	if rpAssertCopy.ClientExtensionResults.PRF.Results != nil {
		t.Fatalf("expected Results stripped in ForRelyingParty assertion copy")
	}

	// Verify Clear wipes PRF slices in place.
	backing := assertA.ClientExtensionResults.PRF.Results.First
	assertA.Clear()
	for i, b := range backing {
		if b != 0 {
			t.Fatalf("byte %d not zeroed after Clear()", i)
		}
	}
}

func TestDiscoverableCredentialSelectionAndPINRetry(t *testing.T) {
	auth := ctaptest.New()
	tr := bothTransports()[0]
	tr.attach(t, auth)

	// Set a PIN on the virtual authenticator first.
	devs, err := ctap.Discover(t.Context(), ctap.DiscoverOptions{Transport: ctap.TransportHID})
	if err != nil || len(devs) != 1 {
		t.Fatalf("ctap.Discover: %v (%d)", err, len(devs))
	}
	rawClient, err := ctap.OpenDescriptor(t.Context(), devs[0])
	if err != nil {
		t.Fatalf("OpenDescriptor: %v", err)
	}
	if err := rawClient.SetPIN(t.Context(), []byte("123456")); err != nil {
		_ = rawClient.Close()
		t.Fatalf("SetPIN: %v", err)
	}
	_ = rawClient.Close()

	pinCalls := 0
	var seenRetries []int
	var seenLastFail []bool
	var selectedUser string

	client := webauthn.New(
		webauthn.WithTransport(ctap.TransportHID),
		webauthn.WithInteraction(&webauthn.Callbacks{
			OnPromptPIN: func(_ context.Context, info webauthn.PINPromptInfo) ([]byte, error) {
				pinCalls++
				seenRetries = append(seenRetries, info.Retries)
				seenLastFail = append(seenLastFail, info.LastAttemptFail)
				if pinCalls == 1 {
					return []byte("000000"), nil // wrong PIN on first attempt
				}
				return []byte("123456"), nil // right PIN on retry and subsequent calls
			},
			OnSelectCredential: func(_ context.Context, candidates []webauthn.CredentialCandidate) (webauthn.CredentialCandidate, error) {
				if len(candidates) != 2 {
					return webauthn.CredentialCandidate{}, errors.New("expected 2 discoverable credential candidates")
				}
				for _, cand := range candidates {
					if cand.UserName == "bob" {
						selectedUser = cand.UserName
						return cand, nil
					}
				}
				return candidates[0], nil
			},
		}),
	)

	origin := "https://accounts.example.com"
	rpID := "accounts.example.com"

	aliceCreated, err := client.Create(t.Context(), origin, webauthn.CreationOptions{
		RP:        webauthn.RelyingPartyEntity{ID: rpID, Name: "Accounts"},
		User:      webauthn.UserEntity{ID: []byte("id-alice"), Name: "alice", DisplayName: "Alice"},
		Challenge: []byte("rk-alice-challenge"),
		AuthenticatorSelection: &webauthn.AuthenticatorSelection{
			ResidentKey:      webauthn.ResidentKeyRequired,
			UserVerification: webauthn.UserVerificationRequired,
		},
	})
	if err != nil {
		t.Fatalf("Create alice: %v", err)
	}

	bobCreated, err := client.Create(t.Context(), origin, webauthn.CreationOptions{
		RP:        webauthn.RelyingPartyEntity{ID: rpID, Name: "Accounts"},
		User:      webauthn.UserEntity{ID: []byte("id-bob"), Name: "bob", DisplayName: "Bob"},
		Challenge: []byte("rk-bob-challenge"),
		AuthenticatorSelection: &webauthn.AuthenticatorSelection{
			ResidentKey:      webauthn.ResidentKeyRequired,
			UserVerification: webauthn.UserVerificationRequired,
		},
	})
	if err != nil {
		t.Fatalf("Create bob: %v", err)
	}

	if pinCalls < 2 || seenLastFail[0] || !seenLastFail[1] || seenRetries[0] <= seenRetries[1] {
		t.Fatalf("unexpected PIN retry telemetry: calls=%d lastFail=%v retries=%v", pinCalls, seenLastFail, seenRetries)
	}

	// Test multi-credential GetAssertion + GetNextAssertion + SelectCredential using a Transport wrapper
	// backed by the same ctaptest.Authenticator.
	multiTr := &multiAssertionTransport{
		auth:    auth,
		credIDs: [][]byte{aliceCreated.RawID, bobCreated.RawID},
	}
	multiClient := webauthn.NewWithCTAP(
		ctap.New(multiTr),
		webauthn.WithInteraction(&webauthn.Callbacks{
			OnPromptPIN: func(context.Context, webauthn.PINPromptInfo) ([]byte, error) {
				return []byte("123456"), nil
			},
			OnSelectCredential: func(_ context.Context, candidates []webauthn.CredentialCandidate) (webauthn.CredentialCandidate, error) {
				if len(candidates) != 2 {
					return webauthn.CredentialCandidate{}, errors.New("expected 2 discoverable credential candidates")
				}
				for _, cand := range candidates {
					if cand.UserName == "bob" {
						selectedUser = cand.UserName
						return cand, nil
					}
				}
				return candidates[0], nil
			},
		}),
	)

	bobChallenge := []byte("select-bob-challenge")
	assertion, err := multiClient.Get(t.Context(), origin, webauthn.RequestOptions{
		Challenge:        bobChallenge,
		RPID:             rpID,
		UserVerification: webauthn.UserVerificationRequired,
	})
	if err != nil {
		t.Fatalf("Get discoverable: %v", err)
	}
	if selectedUser != "bob" {
		t.Fatalf("selectedUser = %q, want \"bob\"", selectedUser)
	}
	if !bytes.Equal(assertion.RawID, bobCreated.RawID) {
		t.Fatalf("assertion selected wrong credential ID")
	}

	bobReg, err := webauthn.VerifyRegistration(bobCreated, webauthn.VerifyOptions{
		ExpectedOrigin:    origin,
		ExpectedRPID:      rpID,
		ExpectedChallenge: []byte("rk-bob-challenge"),
	})
	if err != nil {
		t.Fatalf("VerifyRegistration bob: %v", err)
	}
	authRes, err := webauthn.VerifyAuthentication(assertion, bobReg.CredentialPublicKey, webauthn.VerifyOptions{
		ExpectedOrigin:    origin,
		ExpectedRPID:      rpID,
		ExpectedChallenge: bobChallenge,
	})
	if err != nil {
		t.Fatalf("VerifyAuthentication bob: %v", err)
	}
	if !authRes.UserPresent {
		t.Fatal("expected UserPresent=true")
	}
}

type multiAssertionTransport struct {
	auth        *ctaptest.Authenticator
	credIDs     [][]byte
	pendingNext []byte
}

func (m *multiAssertionTransport) SendCBOR(_ context.Context, cmd byte, payload []byte) ([]byte, error) {
	if cmd == ctap.CmdGetNextAssertion && len(m.pendingNext) > 0 {
		out := m.pendingNext
		m.pendingNext = nil
		return out, nil
	}
	if cmd == ctap.CmdGetAssertion {
		var req map[int]any
		if err := cbor.Unmarshal(payload, &req); err == nil {
			if _, hasAllow := req[3]; !hasAllow && len(m.credIDs) == 2 {
				req[3] = []ctap.CredentialDescriptor{{Type: "public-key", ID: m.credIDs[0]}}
				p1, _ := cbor.Marshal(req)
				r1 := m.auth.HandleRawCBOR(append([]byte{ctap.CmdGetAssertion}, p1...))
				if len(r1) > 1 && r1[0] == ctap.StatusOK {
					req[3] = []ctap.CredentialDescriptor{{Type: "public-key", ID: m.credIDs[1]}}
					p2, _ := cbor.Marshal(req)
					m.pendingNext = m.auth.HandleRawCBOR(append([]byte{ctap.CmdGetAssertion}, p2...))

					var firstMap map[int]any
					if uErr := cbor.Unmarshal(r1[1:], &firstMap); uErr == nil {
						firstMap[5] = uint(2)
						modBody, _ := cbor.Marshal(firstMap)
						return append([]byte{ctap.StatusOK}, modBody...), nil
					}
				}
			}
		}
	}
	rawReq := make([]byte, 1+len(payload))
	rawReq[0] = cmd
	copy(rawReq[1:], payload)
	return m.auth.HandleRawCBOR(rawReq), nil
}

func (m *multiAssertionTransport) SendAPDU(_ context.Context, apdu []byte) ([]byte, uint16, error) {
	resp, err := m.auth.ISO7816Responder()(apdu)
	if err != nil {
		return nil, 0, err
	}
	if len(resp) < 2 {
		return nil, 0, errors.New("short APDU response")
	}
	sw := uint16(resp[len(resp)-2])<<8 | uint16(resp[len(resp)-1])
	return resp[:len(resp)-2], sw, nil
}

func (m *multiAssertionTransport) Wink(context.Context) error { return nil }
func (m *multiAssertionTransport) Close() error               { return nil }

func TestLargeBlobCreateWriteRead(t *testing.T) {
	auth := ctaptest.New()
	bothTransports()[0].attach(t, auth)

	// LargeBlob write in CTAP 2.1 requires UV or ClientPIN.
	devs, err := ctap.Discover(t.Context(), ctap.DiscoverOptions{Transport: ctap.TransportHID})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ctap.OpenDescriptor(t.Context(), devs[0])
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.SetPIN(t.Context(), []byte("654321"))
	_ = raw.Close()

	client := webauthn.New(
		webauthn.WithTransport(ctap.TransportHID),
		webauthn.WithInteraction(&webauthn.Callbacks{
			OnPromptPIN: func(context.Context, webauthn.PINPromptInfo) ([]byte, error) {
				return []byte("654321"), nil
			},
		}),
	)

	origin := "https://blob.example.com"
	rpID := "blob.example.com"
	created, err := client.Create(t.Context(), origin, webauthn.CreationOptions{
		RP:        webauthn.RelyingPartyEntity{ID: rpID, Name: "Blob"},
		User:      webauthn.UserEntity{ID: []byte("blob-user"), Name: "blob", DisplayName: "Blob"},
		Challenge: []byte("blob-create-challenge"),
		AuthenticatorSelection: &webauthn.AuthenticatorSelection{
			ResidentKey:      webauthn.ResidentKeyRequired,
			UserVerification: webauthn.UserVerificationRequired,
		},
		Extensions: webauthn.AuthenticationExtensionsClientInputs{
			LargeBlob: &webauthn.LargeBlobInputs{Support: webauthn.LargeBlobSupportRequired},
		},
	})
	if err != nil {
		t.Fatalf("Create largeBlob: %v", err)
	}
	if created.ClientExtensionResults.LargeBlob == nil || created.ClientExtensionResults.LargeBlob.Supported == nil || !*created.ClientExtensionResults.LargeBlob.Supported {
		t.Fatalf("expected largeBlob.supported=true, got %+v", created.ClientExtensionResults.LargeBlob)
	}

	secretBlob := []byte("stored-large-blob-recovery-material")
	written, err := client.Get(t.Context(), origin, webauthn.RequestOptions{
		Challenge: []byte("blob-write-challenge"),
		RPID:      rpID,
		AllowCredentials: []webauthn.CredentialDescriptor{
			{Type: webauthn.CredentialTypePublicKey, ID: created.RawID},
		},
		UserVerification: webauthn.UserVerificationRequired,
		Extensions: webauthn.AuthenticationExtensionsClientInputs{
			LargeBlob: &webauthn.LargeBlobInputs{Write: secretBlob},
		},
	})
	if err != nil {
		t.Fatalf("Get write largeBlob: %v", err)
	}
	if written.ClientExtensionResults.LargeBlob == nil || written.ClientExtensionResults.LargeBlob.Written == nil || !*written.ClientExtensionResults.LargeBlob.Written {
		t.Fatalf("expected largeBlob.written=true, got %+v", written.ClientExtensionResults.LargeBlob)
	}

	readRes, err := client.Get(t.Context(), origin, webauthn.RequestOptions{
		Challenge: []byte("blob-read-challenge"),
		RPID:      rpID,
		AllowCredentials: []webauthn.CredentialDescriptor{
			{Type: webauthn.CredentialTypePublicKey, ID: created.RawID},
		},
		UserVerification: webauthn.UserVerificationRequired,
		Extensions: webauthn.AuthenticationExtensionsClientInputs{
			LargeBlob: &webauthn.LargeBlobInputs{Read: true},
		},
	})
	if err != nil {
		t.Fatalf("Get read largeBlob: %v", err)
	}
	if readRes.ClientExtensionResults.LargeBlob == nil || !bytes.Equal(readRes.ClientExtensionResults.LargeBlob.Blob, secretBlob) {
		t.Fatalf("largeBlob.blob = %q, want %q", readRes.ClientExtensionResults.LargeBlob.Blob, secretBlob)
	}
}

func TestU2FAppIDFallbackAndVerification(t *testing.T) {
	auth := ctaptest.New()
	bothTransports()[0].attach(t, auth)

	appID := "https://example.com/u2f-appid.json"
	appHash := sha256.Sum256([]byte(appID))
	regChal := sha256.Sum256([]byte("u2f-register-challenge"))

	devs, err := ctap.Discover(t.Context(), ctap.DiscoverOptions{Transport: ctap.TransportHID})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := ctap.OpenDescriptor(t.Context(), devs[0])
	if err != nil {
		t.Fatal(err)
	}
	u2fReg, err := raw.U2FRegister(t.Context(), regChal, appHash)
	_ = raw.Close()
	if err != nil {
		t.Fatalf("U2FRegister: %v", err)
	}
	pubKey := &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(u2fReg.PublicKey[1:33]),
		Y:     new(big.Int).SetBytes(u2fReg.PublicKey[33:65]),
	}

	client := webauthn.New(webauthn.WithTransport(ctap.TransportHID))
	origin := "https://login.example.com"
	rpID := "example.com"
	authChal := []byte("webauthn-u2f-fallback-challenge")

	assertion, err := client.Get(t.Context(), origin, webauthn.RequestOptions{
		Challenge: authChal,
		RPID:      rpID,
		AllowCredentials: []webauthn.CredentialDescriptor{
			{Type: webauthn.CredentialTypePublicKey, ID: u2fReg.KeyHandle},
		},
		UserVerification: webauthn.UserVerificationDiscouraged,
		Extensions: webauthn.AuthenticationExtensionsClientInputs{
			AppID: appID,
		},
	})
	if err != nil {
		t.Fatalf("Get with U2F appid fallback: %v", err)
	}
	if assertion.ClientExtensionResults.AppID == nil || !*assertion.ClientExtensionResults.AppID {
		t.Fatalf("expected clientExtensionResults.appid=true, got %+v", assertion.ClientExtensionResults.AppID)
	}

	verified, err := webauthn.VerifyAuthenticationWithPublicKey(assertion, ctap.COSEAlgES256, pubKey, webauthn.VerifyOptions{
		ExpectedOrigin:    origin,
		ExpectedRPID:      rpID,
		ExpectedAppID:     appID,
		ExpectedChallenge: authChal,
	})
	if err != nil {
		t.Fatalf("VerifyAuthenticationWithPublicKey(appid): %v", err)
	}
	if !verified.UsedAppID || !verified.UserPresent {
		t.Fatalf("expected UsedAppID=true and UserPresent=true, got %+v", verified)
	}
}

func TestU2FOnlyRejectsPRFWithErrPRFUnsupported(t *testing.T) {
	auth := ctaptest.New()
	auth.SetVersions("U2F_V2")
	bothTransports()[0].attach(t, auth)

	client := webauthn.New(webauthn.WithTransport(ctap.TransportHID))
	_, err := client.Get(t.Context(), "https://vault.example.com", webauthn.RequestOptions{
		Challenge: []byte("prf-unsupported-chal"),
		RPID:      "vault.example.com",
		Extensions: webauthn.AuthenticationExtensionsClientInputs{
			PRF: &webauthn.PRFInputs{
				Eval: &webauthn.PRFValues{First: []byte("salt")},
			},
		},
	})
	if !errors.Is(err, webauthn.ErrPRFUnsupported) {
		t.Fatalf("err = %v, want ErrPRFUnsupported", err)
	}
}

func TestNegativeVerificationChecks(t *testing.T) {
	auth := ctaptest.New()
	bothTransports()[0].attach(t, auth)
	client := webauthn.New(webauthn.WithTransport(ctap.TransportHID))

	origin := "https://vault.example.com"
	rpID := "vault.example.com"
	createChal := []byte("neg-create-challenge")
	created, err := client.Create(t.Context(), origin, webauthn.CreationOptions{
		RP:        webauthn.RelyingPartyEntity{ID: rpID, Name: "Vault"},
		User:      webauthn.UserEntity{ID: []byte("u-neg"), Name: "neg", DisplayName: "Neg"},
		Challenge: createChal,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	if _, err := webauthn.VerifyRegistration(created, webauthn.VerifyOptions{
		ExpectedOrigin:    origin,
		ExpectedRPID:      rpID,
		ExpectedChallenge: []byte("different-challenge"),
	}); !errors.Is(err, webauthn.ErrInvalidClientData) {
		t.Fatalf("wrong challenge err = %v, want ErrInvalidClientData", err)
	}

	if _, err := webauthn.VerifyRegistration(created, webauthn.VerifyOptions{
		ExpectedOrigin:    "https://other.example.com",
		ExpectedRPID:      "example.com",
		ExpectedChallenge: createChal,
	}); !errors.Is(err, webauthn.ErrInvalidOrigin) {
		t.Fatalf("wrong origin err = %v, want ErrInvalidOrigin", err)
	}

	reg, err := webauthn.VerifyRegistration(created, webauthn.VerifyOptions{
		ExpectedOrigin:    origin,
		ExpectedRPID:      rpID,
		ExpectedChallenge: createChal,
	})
	if err != nil {
		t.Fatalf("VerifyRegistration: %v", err)
	}

	getChal := []byte("neg-get-challenge")
	assertion, err := client.Get(t.Context(), origin, webauthn.RequestOptions{
		Challenge: getChal,
		RPID:      rpID,
		AllowCredentials: []webauthn.CredentialDescriptor{
			{Type: webauthn.CredentialTypePublicKey, ID: created.RawID},
		},
	})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}

	// Corrupt signature -> ErrInvalidAssertion
	badSig := assertion.ForRelyingParty()
	badSig.Response.Signature[len(badSig.Response.Signature)-1] ^= 0xff
	if _, err := webauthn.VerifyAuthentication(badSig, reg.CredentialPublicKey, webauthn.VerifyOptions{
		ExpectedOrigin:    origin,
		ExpectedRPID:      rpID,
		ExpectedChallenge: getChal,
	}); !errors.Is(err, webauthn.ErrInvalidAssertion) {
		t.Fatalf("tampered sig err = %v, want ErrInvalidAssertion", err)
	}

	// RequireUserVerified without UV -> ErrInvalidAssertion
	if _, err := webauthn.VerifyAuthentication(assertion, reg.CredentialPublicKey, webauthn.VerifyOptions{
		ExpectedOrigin:      origin,
		ExpectedRPID:        rpID,
		ExpectedChallenge:   getChal,
		RequireUserVerified: true,
	}); !errors.Is(err, webauthn.ErrInvalidAssertion) {
		t.Fatalf("missing UV err = %v, want ErrInvalidAssertion", err)
	}
}

func TestParseOptionsJSON(t *testing.T) {
	wrappedCreation := []byte(`{
		"publicKey": {
			"rp": {"id": "example.com", "name": "Example"},
			"user": {"id": "dXNlci0x", "name": "alice", "displayName": "Alice"},
			"challenge": "Y2hhbGxlbmdl",
			"pubKeyCredParams": [{"type": "public-key", "alg": -7}],
			"extensions": {"credProps": true, "prf": {}}
		}
	}`)
	co, err := webauthn.ParseCreationOptionsJSON(wrappedCreation)
	if err != nil {
		t.Fatalf("ParseCreationOptionsJSON: %v", err)
	}
	if co.RP.ID != "example.com" || string(co.User.ID) != "user-1" || string(co.Challenge) != "challenge" || !co.Extensions.CredProps || co.Extensions.PRF == nil {
		t.Fatalf("unexpected CreationOptions: %+v", co)
	}

	requestJSON := []byte(`{
		"challenge": "Z2V0LWNoYWw",
		"rpId": "example.com",
		"allowCredentials": [{"type": "public-key", "id": "Y3JlZC0x"}],
		"extensions": {"prf": {"eval": {"first": "c2FsdDE"}}}
	}`)
	ro, err := webauthn.ParseRequestOptionsJSON(requestJSON)
	if err != nil {
		t.Fatalf("ParseRequestOptionsJSON: %v", err)
	}
	if ro.RPID != "example.com" || string(ro.Challenge) != "get-chal" || len(ro.AllowCredentials) != 1 || string(ro.AllowCredentials[0].ID) != "cred-1" {
		t.Fatalf("unexpected RequestOptions: %+v", ro)
	}
	if ro.Extensions.PRF == nil || ro.Extensions.PRF.Eval == nil || string(ro.Extensions.PRF.Eval.First) != "salt1" {
		t.Fatalf("unexpected PRF extension in RequestOptions: %+v", ro.Extensions.PRF)
	}

	// Verify Base64URL encodes strictly unpadded with json/v2.
	encoded, err := jsonv2.Marshal(ro.AllowCredentials[0].ID)
	if err != nil {
		t.Fatalf("Marshal Base64URL: %v", err)
	}
	if strings.Contains(string(encoded), "=") || string(encoded) != `"Y3JlZC0x"` {
		t.Fatalf("encoded Base64URL = %s, want unpadded \"Y3JlZC0x\"", encoded)
	}
}
