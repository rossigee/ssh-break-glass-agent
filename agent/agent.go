// Package agent exposes the break-glass device as an ssh-agent. The device is
// the only key holder: the agent lists its Ed25519 key and forwards each
// signing request to the device, which needs a button press to approve it.
package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/rossigee/ssh-break-glass-agent/device"
	"github.com/rossigee/ssh-break-glass-agent/protocol"
)

// Label is sent to the device with each request and shown on its screen.
const Label = "ssh"

// KeyComment is the comment the key carries in the agent listing.
const KeyComment = "ssh-break-glass"

var errReadOnly = errors.New("ssh-break-glass-agent: the device key cannot be added, removed or locked")

// Agent implements golang.org/x/crypto/ssh/agent.Agent on top of a Device.
type Agent struct {
	dev *device.Device
	// Logf reports what the agent does. It never receives signature data.
	Logf func(format string, args ...any)
}

// New returns an Agent backed by dev.
func New(dev *device.Device) *Agent {
	return &Agent{dev: dev, Logf: log.Printf}
}

// List returns the device key. If the device is not connected it returns an
// empty list, so that the client moves on to its other keys.
func (a *Agent) List() ([]*sshagent.Key, error) {
	pub, err := a.dev.PublicKey()
	if err != nil {
		a.Logf("device unavailable, listing no keys: %v", err)
		return nil, nil
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return []*sshagent.Key{{
		Format:  sshPub.Type(),
		Blob:    sshPub.Marshal(),
		Comment: KeyComment,
	}}, nil
}

// Sign forwards data to the device. The SHA256 of the data is logged in the
// same hex layout the device shows, so the operator can compare the two before
// pressing OK. The key must be the one List returned; the device is asked to
// sign only if its key still matches.
func (a *Agent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	pub, err := ed25519Key(key)
	if err != nil {
		return nil, err
	}

	a.Logf("signing request, SHA256 of data: %s (compare with the device screen)", DataHash(data))
	sig, err := a.dev.SignFor(pub, Label, data)
	if err != nil {
		a.Logf("signing refused or failed: %v", err)
		return nil, err
	}
	if len(sig) != protocol.SignatureLen {
		return nil, fmt.Errorf("ssh-break-glass-agent: device returned %d signature bytes", len(sig))
	}
	a.Logf("signing approved")
	return &ssh.Signature{Format: ssh.KeyAlgoED25519, Blob: sig}, nil
}

// Add is not supported: the private key never leaves the device.
func (a *Agent) Add(sshagent.AddedKey) error { return errReadOnly }

// Remove is not supported.
func (a *Agent) Remove(ssh.PublicKey) error { return errReadOnly }

// RemoveAll is not supported.
func (a *Agent) RemoveAll() error { return errReadOnly }

// Lock is not supported.
func (a *Agent) Lock([]byte) error { return errReadOnly }

// Unlock is not supported.
func (a *Agent) Unlock([]byte) error { return errReadOnly }

// Signers is not supported: signing goes through Sign, not local signers.
func (a *Agent) Signers() ([]ssh.Signer, error) { return nil, errReadOnly }

// Serve runs the agent protocol on conn until the connection closes.
func (a *Agent) Serve(conn io.ReadWriter) error {
	return sshagent.ServeAgent(a, conn)
}

// ed25519Key returns the raw 32-byte key of an ssh-ed25519 public key. The wire
// form is a string "ssh-ed25519" followed by a string holding the key, and
// anything of another shape is refused.
func ed25519Key(key ssh.PublicKey) (ed25519.PublicKey, error) {
	if key.Type() != ssh.KeyAlgoED25519 {
		return nil, errors.New("ssh-break-glass-agent: only ssh-ed25519 keys are held")
	}
	wire := key.Marshal()
	want := 4 + len(ssh.KeyAlgoED25519) + 4 + ed25519.PublicKeySize
	if len(wire) != want {
		return nil, fmt.Errorf("ssh-break-glass-agent: ssh-ed25519 key is %d bytes, want %d", len(wire), want)
	}
	return ed25519.PublicKey(bytes.Clone(wire[want-ed25519.PublicKeySize:])), nil
}

// DataHash returns the SHA256 of data as 64 lowercase hex characters in four
// groups of 16, separated by spaces. The device draws the same text, one group
// per line, so the operator can compare them character by character.
func DataHash(data []byte) string {
	sum := sha256.Sum256(data)
	h := hex.EncodeToString(sum[:])
	return h[0:16] + " " + h[16:32] + " " + h[32:48] + " " + h[48:64]
}
