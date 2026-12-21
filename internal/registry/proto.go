package registry

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Request is what clients send. Sig signs Message(), proving the sender
// holds the owner key; TS stops old requests from being replayed.
type Request struct {
	Kind string `json:"kind"` // claim | status | cert | describe
	Name string `json:"name"`
	// Purpose says what the site will host; required for dynamic sites.
	Purpose string `json:"purpose,omitempty"`
	Dynamic bool   `json:"dynamic,omitempty"` // wants to run an app, not just files
	PubKey  string `json:"pubkey"`            // base64 ed25519
	TS      int64  `json:"ts"`
	CSR     string `json:"csr,omitempty"` // PEM, for kind=cert
	Sig     string `json:"sig"`
}

func (r *Request) Message() []byte {
	h := sha256.Sum256([]byte(r.CSR))
	m := fmt.Sprintf("selfnet-registry/1\n%s\n%s\n%d\n%s", r.Kind, r.Name, r.TS, hex.EncodeToString(h[:]))
	if r.Purpose != "" || r.Dynamic {
		// Added later; requests without these keep the original format.
		p := sha256.Sum256([]byte(r.Purpose))
		m += fmt.Sprintf("\n%s\n%t", hex.EncodeToString(p[:]), r.Dynamic)
	}
	return []byte(m)
}

// Sign fills PubKey, TS and Sig.
func (r *Request) Sign(priv ed25519.PrivateKey) {
	r.PubKey = base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	r.TS = time.Now().Unix()
	r.Sig = base64.StdEncoding.EncodeToString(ed25519.Sign(priv, r.Message()))
}

// Verify checks the signature and freshness.
func (r *Request) Verify() error {
	pub, err := base64.StdEncoding.DecodeString(r.PubKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("bad public key")
	}
	sig, err := base64.StdEncoding.DecodeString(r.Sig)
	// Only the canonical encoding, so one signature has one spelling and
	// the replay check can't be dodged (the decoder skips newlines).
	if err != nil || base64.StdEncoding.EncodeToString(sig) != r.Sig ||
		base64.StdEncoding.EncodeToString(pub) != r.PubKey {
		return errors.New("bad signature")
	}
	if d := time.Since(time.Unix(r.TS, 0)); d > 5*time.Minute || d < -5*time.Minute {
		return errors.New("request too old (check your clock)")
	}
	if !ed25519.Verify(pub, r.Message(), sig) {
		return errors.New("signature does not match")
	}
	return nil
}

// Response is what the registry returns.
type Response struct {
	Status           Status    `json:"status,omitempty"`
	Message          string    `json:"message,omitempty"`
	Token            string    `json:"token,omitempty"`
	Expires          time.Time `json:"expires,omitempty"`
	Cert             string    `json:"cert,omitempty"`    // PEM chain
	Dynamic          bool      `json:"dynamic,omitempty"` // approved to run an app
	Purpose          string    `json:"purpose,omitempty"`
	DynamicRequested bool      `json:"dynamic_requested,omitempty"`
	Error            string    `json:"error,omitempty"`
}
