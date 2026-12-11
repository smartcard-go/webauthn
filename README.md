# smartcard-go/webauthn

Pure-Go (`CGO_ENABLED=0`) W3C WebAuthn Level 3 **Client** and **Relying Party** verification library built on [`github.com/smartcard-go/ctap`](https://github.com/smartcard-go/ctap).

Requires Go 1.27+ (uses `encoding/json/v2`).

## Features

- **Hardware-backed WebAuthn Client** (`webauthn.New`) over USB CTAPHID and PC/SC NFC (`ctap.Discover`, `ctap.OpenDescriptor`):
  - `Create` (`webauthn.create`) with ES256, EdDSA, RS256, and post-quantum ML-DSA (`ctap.COSEAlg*`), `credProps`, `none`/`direct`/`indirect`/`enterprise` attestation handling, and CBOR `attestationObject` + DER SPKI public key export
  - `Get` (`webauthn.get`) with resident-key multi-credential selection (`SelectCredential`), CTAP2 `largeBlob` read/write, and CTAP1/U2F `appid` fallback
  - Full PIN/UV token acquisition with wrong-PIN retry loops and `bytes.Clone` + memory wiping so `ctap`'s in-place PIN normalization doesn't break retries
  - **WebAuthn Level 3 `prf` extension** (`hmac-secret` / `hmac-secret-mc`): `DerivePRFSalt` (`SHA-256("WebAuthn PRF\x00" || input)`), `eval` + `evalByCredential`, client-only secret isolation (`ForRelyingParty()` strips `PRF.Results` while keeping `Enabled`/`CredProps`/`AppID`), and `.Clear()` wiping
  - Strict W3C §5.4.3 origin and RP ID validation (`ValidateOriginAndRPID`), permitting `https://` and loopback `http://` (`localhost`, `127.0.0.1`, `::1`) unless `WithAllowInsecureOrigin(true)` is opted in
- **Relying Party Verifier**:
  - `VerifyRegistration` and `VerifyAuthentication` / `VerifyAuthenticationWithPublicKey` validating `CollectedClientData` (`type`, constant-time `challenge`, canonical `origin`, `crossOrigin`), `attestationObject` CBOR, `RPIDHash`, UP/UV flags, `SignCount` clone detection (`SignCountCloned`), and cryptographic verification via `ctap.VerifyAttestation` / `ctap.VerifyAssertionWithPublicKey`.

## Usage

```go
client := webauthn.New(
    webauthn.WithTransport(ctap.TransportAuto),
    webauthn.WithInteraction(&webauthn.Callbacks{
        OnPromptPIN: func(ctx context.Context, info webauthn.PINPromptInfo) ([]byte, error) {
            return promptUserPIN(info.RPID, info.Retries)
        },
        OnTouch: func(ctx context.Context, dev webauthn.DeviceInfo) {
            fmt.Printf("Touch %s...\n", dev.Name)
        },
    }),
)

cred, err := client.Get(ctx, "https://vault.example.com", opts)
if err != nil {
    return err
}
defer cred.Clear()

// Send only ForRelyingParty() over the wire so PRF.Results stay strictly client-side.
payloadForServer := cred.ForRelyingParty()
```

## Verification

```sh
make check
```
