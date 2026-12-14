package webauthn

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// ValidateOriginAndRPID validates caller origin and effective RP ID per W3C WebAuthn
// Level 3 (§5.4.3 and Secure Contexts).
//
// If rpID is empty, it defaults to the origin host. HTTP origins are only permitted
// for loopback hosts (localhost, 127.0.0.1, ::1) unless allowInsecure is true.
func ValidateOriginAndRPID(origin, rpID string, allowInsecure bool) (effectiveRPID, canonicalOrigin string, err error) {
	trimmedOrigin := strings.TrimSpace(origin)
	if trimmedOrigin == "" {
		return "", "", fmt.Errorf("%w: empty origin", ErrInvalidOrigin)
	}

	u, err := url.Parse(trimmedOrigin)
	if err != nil {
		return "", "", fmt.Errorf("%w: %v", ErrInvalidOrigin, err)
	}
	if u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", "", fmt.Errorf("%w: origin %q must only contain scheme, host, and optional port", ErrInvalidOrigin, origin)
	}

	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if scheme == "" || host == "" {
		return "", "", fmt.Errorf("%w: origin %q missing scheme or host", ErrInvalidOrigin, origin)
	}

	isLoopback := isLoopbackHost(host)
	switch scheme {
	case "https":
	case "http":
		if !isLoopback && !allowInsecure {
			return "", "", fmt.Errorf("%w: insecure http origin %q requires loopback host or AllowInsecureOrigin", ErrInvalidOrigin, origin)
		}
	default:
		return "", "", fmt.Errorf("%w: unsupported origin scheme %q", ErrInvalidOrigin, scheme)
	}

	port := u.Port()
	if port != "" {
		canonicalHost := host
		if strings.Contains(host, ":") {
			canonicalHost = "[" + host + "]"
		}
		canonicalOrigin = scheme + "://" + canonicalHost + ":" + port
	} else {
		canonicalHost := host
		if strings.Contains(host, ":") {
			canonicalHost = "[" + host + "]"
		}
		canonicalOrigin = scheme + "://" + canonicalHost
	}

	candidateRPID := strings.ToLower(strings.TrimSpace(rpID))
	if candidateRPID == "" {
		return host, canonicalOrigin, nil
	}

	if err := validateRPIDFormat(candidateRPID); err != nil {
		return "", "", err
	}

	if !rpIDMatchesOriginHost(origin, host, candidateRPID) {
		return "", "", fmt.Errorf("%w: rpId %q is not a registrable domain suffix of origin host %q", ErrRPIDMismatch, candidateRPID, host)
	}

	return candidateRPID, canonicalOrigin, nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback()
	}
	return false
}

func validateRPIDFormat(rpID string) error {
	if rpID == "" || strings.HasPrefix(rpID, ".") || strings.HasSuffix(rpID, ".") || strings.Contains(rpID, "..") {
		return fmt.Errorf("%w: invalid rpId %q", ErrRPIDMismatch, rpID)
	}
	if _, err := netip.ParseAddr(rpID); err == nil {
		return nil
	}
	if strings.ContainsAny(rpID, ":/?#\\@ \t\r\n") {
		return fmt.Errorf("%w: invalid characters in rpId %q", ErrRPIDMismatch, rpID)
	}
	return nil
}

func rpIDMatchesOriginHost(_ string, originHost, rpID string) bool {
	if rpID == originHost {
		return true
	}
	// IP address origins require an exact match; domain suffix matching does not apply.
	if _, err := netip.ParseAddr(originHost); err == nil {
		return false
	}
	if _, err := netip.ParseAddr(rpID); err == nil {
		return false
	}
	if !strings.HasSuffix(originHost, "."+rpID) {
		return false
	}
	// Reject public suffixes (e.g. "com", "co.uk", "github.io", "test").
	if etld, _ := publicsuffix.PublicSuffix(rpID); rpID == etld {
		return false
	}
	if etld1, err := publicsuffix.EffectiveTLDPlusOne(originHost); err == nil {
		if rpID != etld1 && !strings.HasSuffix(rpID, "."+etld1) {
			return false
		}
	}
	return true
}

// ValidateAppID validates an FIDO U2F appid extension value against the caller origin and rpID.
func ValidateAppID(appID, callerOrigin, rpID string, allowInsecure bool) error {
	if appID == "" {
		return nil
	}
	u, err := url.Parse(appID)
	if err != nil {
		return fmt.Errorf("%w: invalid appid %q: %v", ErrInvalidOrigin, appID, err)
	}
	appOrigin := u.Scheme + "://" + u.Host
	if u.Host == "" {
		return fmt.Errorf("%w: appid %q missing host", ErrInvalidOrigin, appID)
	}
	// Validate the appID origin scheme/host, and confirm it aligns with callerOrigin/rpID.
	appRPID, _, err := ValidateOriginAndRPID(appOrigin, "", allowInsecure)
	if err != nil {
		return fmt.Errorf("%w: invalid appid %q: %v", ErrInvalidOrigin, appID, err)
	}
	callerURL, _ := url.Parse(callerOrigin)
	callerHost := ""
	if callerURL != nil {
		callerHost = strings.ToLower(callerURL.Hostname())
	}
	if rpID != "" && rpIDMatchesOriginHost(appOrigin, appRPID, rpID) {
		return nil
	}
	if callerHost != "" && (appRPID == callerHost || strings.HasSuffix(callerHost, "."+appRPID) || strings.HasSuffix(appRPID, "."+callerHost)) {
		return nil
	}
	return fmt.Errorf("%w: appid %q does not match caller origin %q", ErrRPIDMismatch, appID, callerOrigin)
}
