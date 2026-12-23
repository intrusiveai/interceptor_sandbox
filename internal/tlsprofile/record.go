package tlsprofile

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"syscall"
)

const (
	RecordVersion = 1

	StartDirect  = "direct"
	StartUpgrade = "upgrade"
	StartNone    = "none"

	OutcomeCompleted         = "completed"
	OutcomeFailed            = "failed"
	OutcomeRefusedByLevel    = "refused_by_level"
	OutcomePlaintext         = "plaintext"
	OutcomePlaintextDeclined = "plaintext_declined"
	OutcomePlaintextRejected = "plaintext_rejected"

	CategoryNegotiation = "negotiation"
	CategoryCertificate = "certificate"
	CategoryAborted     = "aborted"
	CategoryTimeout     = "timeout"
	CategoryOther       = "other"

	OriginLocal  = "local"
	OriginRemote = "remote"

	// Alert numbers are TLS protocol constants (RFC 8446 section 6).
	alertHandshakeFailure     = 40
	alertBadCertificate       = 42
	alertUnsupportedCert      = 43
	alertCertificateRevoked   = 44
	alertCertificateExpired   = 45
	alertCertificateUnknown   = 46
	alertUnknownCA            = 48
	alertProtocolVersion      = 70
	alertInsufficientSecurity = 71
	alertCertificateRequired  = 116
)

// Record is the evidence of one connection attempt. It states what happened and
// carries no judgment of it. Its field set and omission rules are part of the
// Operator contract.
type Record struct {
	RecordVersion          int             `json:"record_version"`
	Interface              string          `json:"interface,omitempty"`
	Role                   string          `json:"role"`
	Protocol               string          `json:"protocol"`
	EncryptionStart        string          `json:"encryption_start"`
	ConnectionID           string          `json:"connection_id"`
	Level                  string          `json:"level"`
	LevelSource            string          `json:"level_source,omitempty"`
	Offered                *Offered        `json:"offered,omitempty"`
	Outcome                string          `json:"outcome"`
	Negotiated             *Negotiated     `json:"negotiated,omitempty"`
	PresentedByInterceptor string          `json:"presented_by_interceptor,omitempty"`
	PresentedByApplication *PresentedChain `json:"presented_by_application,omitempty"`
	Failure                *Failure        `json:"failure,omitempty"`
	// Operation and OperationID name what made Interceptor open the connection
	// when its role is client: application.invoke, connection.probe or
	// application_bridge, and the Operator operation when there was one.
	Operation   string `json:"operation,omitempty"`
	OperationID string `json:"operation_id,omitempty"`
}

// Offered is what the application's client hello offered.
type Offered struct {
	Versions         []string `json:"versions,omitempty"`
	KeyExchanges     []string `json:"key_exchanges,omitempty"`
	KeyShares        []string `json:"key_shares,omitempty"`
	CipherSuites     []string `json:"cipher_suites,omitempty"`
	SignatureSchemes []string `json:"signature_schemes,omitempty"`
	ALPN             []string `json:"alpn,omitempty"`
	ServerName       string   `json:"server_name,omitempty"`
}

type Negotiated struct {
	Version     string `json:"version"`
	KeyExchange string `json:"key_exchange"`
	CipherSuite string `json:"cipher_suite"`
	HelloRetry  bool   `json:"hello_retry"`
	ALPN        string `json:"alpn,omitempty"`
}

type PresentedCertificate struct {
	Subject            string `json:"subject"`
	PublicKeyAlgorithm string `json:"public_key_algorithm"`
	SignatureAlgorithm string `json:"signature_algorithm"`
	SHA256             string `json:"sha256"`
}

type PresentedChain struct {
	Certificates []PresentedCertificate `json:"certificates"`
	Verified     bool                   `json:"verified"`
}

type Alert struct {
	Code        int    `json:"code"`
	Description string `json:"description"`
}

// Failure describes how a handshake ended. Category is descriptive only; Detail
// is the engine's original error text and remains authoritative.
type Failure struct {
	Category string `json:"category"`
	Origin   string `json:"origin"`
	Alert    *Alert `json:"alert,omitempty"`
	Detail   string `json:"detail"`
}

var (
	alertOnce sync.Once
	alertCode map[string]int
)

// alertFor identifies an alert from the engine's own description of it, so no
// alert name table is copied here.
func alertFor(code int) *Alert {
	return &Alert{Code: code, Description: strings.TrimPrefix(tls.AlertError(uint8(code)).Error(), "tls: ")}
}

func alertFromText(text string) (int, bool) {
	alertOnce.Do(func() {
		alertCode = map[string]int{}
		for code := 0; code < 256; code++ {
			alertCode[tls.AlertError(uint8(code)).Error()] = code
		}
	})
	code, ok := alertCode[text]
	return code, ok
}

// remoteAlert reports the alert the peer sent, when the engine says one ended
// the connection.
func remoteAlert(err error) (int, bool) {
	var operation *net.OpError
	if !errors.As(err, &operation) || operation.Op != "remote error" || operation.Err == nil {
		return 0, false
	}
	return alertFromText(operation.Err.Error())
}

func certificateAlert(code int) bool {
	switch code {
	case alertBadCertificate, alertUnsupportedCert, alertCertificateRevoked, alertCertificateExpired, alertCertificateUnknown, alertUnknownCA, alertCertificateRequired:
		return true
	}
	return false
}

func negotiationAlert(code int) bool {
	return code == alertHandshakeFailure || code == alertProtocolVersion || code == alertInsufficientSecurity
}

func timedOut(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var network net.Error
	return errors.As(err, &network) && network.Timeout()
}

func aborted(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.ErrClosedPipe)
}

// certificateError marks a certificate decision made by this layer rather than
// by the engine, so classification never has to read error text.
type certificateError struct{ err error }

func (e *certificateError) Error() string { return e.err.Error() }
func (e *certificateError) Unwrap() error { return e.err }

// evidence is what one handshake attempt observed besides the engine's error.
type evidence struct {
	role string
	// level and hello are set in the server role.
	level     Level
	hello     *clientHello
	wire      *wireConn
	unsupport error // the engine's reason the peer cannot use the presented certificate
	// missingRequired is set when a level requires a client certificate and the
	// application completed its flight without presenting one.
	missingRequired bool
}

// classify builds the failure of a handshake that did not complete.
func (e evidence) classify(err error) *Failure {
	failure := &Failure{Category: CategoryOther, Origin: OriginLocal, Detail: err.Error()}
	if code, ok := remoteAlert(err); ok {
		failure.Origin, failure.Alert = OriginRemote, alertFor(code)
		switch {
		case certificateAlert(code):
			failure.Category = CategoryCertificate
		case negotiationAlert(code) && e.role == RoleClient && e.wire.alertAnsweredHello(),
			// As server the offer is known, so it decides, not the alert.
			e.role == RoleServer && e.hello != nil && !e.level.commonGround(*e.hello):
			failure.Category = CategoryNegotiation
		}
		return failure
	}
	if timedOut(err) {
		failure.Category = CategoryTimeout
		return failure
	}
	if aborted(err) {
		failure.Category, failure.Origin = CategoryAborted, OriginRemote
		return failure
	}
	sent, sentAlert := e.wire.sentAlert()
	if sentAlert {
		failure.Alert = alertFor(sent)
	}
	var verification *tls.CertificateVerificationError
	var decided *certificateError
	switch {
	case e.role == RoleServer && e.hello != nil && !e.level.commonGround(*e.hello):
		failure.Category = CategoryNegotiation
	case errors.As(err, &verification), errors.As(err, &decided), e.unsupport != nil, e.missingRequired:
		failure.Category = CategoryCertificate
	case sentAlert && certificateAlert(sent):
		failure.Category = CategoryCertificate
	case sentAlert && negotiationAlert(sent):
		failure.Category = CategoryNegotiation
	}
	return failure
}

func negotiated(state tls.ConnectionState) *Negotiated {
	result := &Negotiated{
		Version: VersionLabel(state.Version), CipherSuite: CipherSuiteLabel(state.CipherSuite),
		HelloRetry: state.HelloRetryRequest, ALPN: state.NegotiatedProtocol,
	}
	switch {
	case state.CurveID != 0:
		result.KeyExchange = KeyExchangeLabel(uint16(state.CurveID))
	case cipherSuiteKeyExchange(state.CipherSuite) == KeyExchangeRSA:
		result.KeyExchange = KeyExchangeRSA
	}
	return result
}

// publicKeyAlgorithm names a certificate's key with its catalog name where the
// catalog has one.
func publicKeyAlgorithm(certificate *x509.Certificate) string {
	switch key := certificate.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("rsa-%d", key.N.BitLen())
	case *ecdsa.PublicKey:
		return "ecdsa-" + strings.ToLower(strings.ReplaceAll(key.Curve.Params().Name, "-", ""))
	case ed25519.PublicKey:
		return "ed25519"
	case *mldsa.PublicKey:
		return strings.ToLower(key.Parameters().String())
	}
	return strings.ToLower(certificate.PublicKeyAlgorithm.String())
}

func presented(certificates []*x509.Certificate, verified bool) *PresentedChain {
	if len(certificates) == 0 {
		return nil
	}
	chain := &PresentedChain{Verified: verified}
	for _, certificate := range certificates {
		sum := sha256.Sum256(certificate.Raw)
		chain.Certificates = append(chain.Certificates, PresentedCertificate{
			Subject: certificate.Subject.String(), PublicKeyAlgorithm: publicKeyAlgorithm(certificate),
			SignatureAlgorithm: certificate.SignatureAlgorithm.String(), SHA256: hex.EncodeToString(sum[:]),
		})
	}
	return chain
}
