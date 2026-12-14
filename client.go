package webauthn

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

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
