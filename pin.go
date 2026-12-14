package webauthn

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/smartcard-go/ctap"
)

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
