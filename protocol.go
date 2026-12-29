package publicingress

import "time"

// ALPN is the registration protocol of the public ingress
// (public-ingress-goservice). It is served on the public port beside h2 and
// http/1.1.
const ALPN = "public-ingress/1"

// Control-stream operations.
const (
	OpClaim      = "claim"
	OpClaimed    = "claimed"
	OpRefused    = "refused"
	OpRelease    = "release"
	OpRevoked    = "revoked"
	OpGoaway     = "goaway"
	OpIssuerKeys = "issuer-keys"
	OpEnded      = "ended"
	OpStatus     = "status"
)

// Refusal reasons returned on a refused claim.
const (
	NotDeclared = "not-declared"
	HeldByOther = "held-by-other"
	BadIdentity = "bad-identity"
	Reserved    = "reserved"
	// Draining: this task is stopping; another task takes the claim.
	Draining = "draining"
	// CertificateExpired: the workload certificate is at or within its
	// handover window before NotAfter; the client must dial with its renewed
	// certificate.
	CertificateExpired = "certificate-expired"
)

// Bounds on issuer control lines enforced by both ends.
const (
	MaxIssuerKeys   = 4
	MaxEndedPerLine = 256
)

// Message is one control-stream line exchanged between a claiming service and
// the public ingress. Status answers use StatusMessage so that client-sent
// control lines never unmarshal status fields.
type Message struct {
	Op       string   `json:"op"`
	Prefixes []string `json:"prefixes,omitempty"`
	Service  string   `json:"service,omitempty"`
	Version  string   `json:"version,omitempty"`
	Task     string   `json:"task,omitempty"`
	// Instance names the claiming task (its host name), sent in claim; it
	// tells a hand-over between tasks from a second session of one task.
	Instance string `json:"instance,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Prefix   string `json:"prefix,omitempty"`
	// Keys are an issuer's Ed25519 public keys (op issuer-keys), unpadded
	// base64url of 32 bytes each.
	Keys []string `json:"keys,omitempty"`
	// Ended are key ids an issuer ended (op ended).
	Ended []EndedID `json:"ended,omitempty"`
}

// EndedID is one key id an issuer ended, and until when (Unix seconds) the
// ingress must refuse it.
type EndedID struct {
	ID    string `json:"id"`
	Until int64  `json:"until"`
}

// StatusMessage answers the op status: what is routed now and what was
// forwarded since the ingress started. It is a type of its own so that
// Message, which reads what a claiming client sends, carries no status fields.
type StatusMessage struct {
	Op     string `json:"op"`
	Status Status `json:"status"`
}

// Status is the state of every endpoint at the public ingress. It names
// routes, the paths the certificates state or stated, and nothing a public
// caller sent.
type Status struct {
	// StartedAt tells one process from the next: the counts start there.
	StartedAt time.Time `json:"startedAt"`
	Now       time.Time `json:"now"`
	// Paths are sorted by host, then path, then principal.
	Paths []PathStatus `json:"paths"`
	// Conflicts are two applications that claim one path on one host, sorted;
	// always present, [] when none.
	Conflicts []ConflictStatus `json:"conflicts"`
}

// PathStatus is one endpoint at the public ingress.
type PathStatus struct {
	Host      string `json:"host"`
	Path      string `json:"path"`
	Principal string `json:"principal"`
	// Live: at least one session is routed there. LiveSince is since when
	// without a gap: a hand-over between two sessions does not move it.
	Live      bool      `json:"live"`
	LiveSince time.Time `json:"liveSince,omitzero"`
	Sessions  int       `json:"sessions"`
	// Requests are those forwarded since StartedAt; it never goes down.
	Requests      int64     `json:"requests"`
	LastRequestAt time.Time `json:"lastRequestAt,omitzero"`
	// Source is where the path comes from (always "certificate").
	Source string `json:"source"`
	// Remembered: the remembered statement of the application's newest
	// certificate names the path; with Live false its service is away, and
	// the ingress answers 503.
	Remembered bool `json:"remembered,omitzero"`
}

// ConflictStatus is one conflict: Holder keeps Path on Host, Claimant was
// refused held-by-other since Since (first seen).
type ConflictStatus struct {
	Host     string    `json:"host"`
	Path     string    `json:"path"`
	Holder   string    `json:"holder"`
	Claimant string    `json:"claimant"`
	Since    time.Time `json:"since"`
}
