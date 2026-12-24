// Package device talks to the break-glass device over USB serial.
//
// Every operation opens the port, does its work and closes the port. Nothing
// is cached between operations, so the device can be unplugged, replugged or
// used by another program without restarting the agent. Operations are
// serialised: a second caller waits for the first to finish.
package device

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"time"

	"github.com/rossigee/ssh-break-glass-agent/protocol"
)

// closeLogged closes c once its exchange has ended. Nothing can act on a close
// error at that point, so it is logged rather than dropped.
func closeLogged(what string, c io.Closer) {
	if err := c.Close(); err != nil {
		log.Printf("close %s: %v", what, err)
	}
}

// ApprovalWindow is how long the device waits for a button press. It matches
// BG_APPROVE_TIMEOUT_MS (30 s) in the device firmware.
const ApprovalWindow = 30 * time.Second

// helloTimeout bounds the HELLO exchange, which the device answers at once.
const helloTimeout = 3 * time.Second

// responseSlack is extra time past the approval window, so a press at the last
// moment is still read rather than being lost to a local timeout.
const responseSlack = 5 * time.Second

// ErrNoReply means the device sent nothing in time. A device that is not in
// "Sign over USB" mode sends no frames, so this usually means the wrong mode.
var ErrNoReply = errors.New("no reply from the device (is it in Sign over USB mode?)")

// ErrKeyChanged means the device's key is not the one the caller expects, for
// example after the device was replaced or its seed was retired.
var ErrKeyChanged = errors.New("device key differs from the key the agent listed")

var errTimeout = errors.New("timed out")

// Opener opens a fresh connection to the device.
type Opener func() (io.ReadWriteCloser, error)

// ErrNotApproved is returned when the device gives a status other than APPROVED.
type ErrNotApproved struct {
	Status protocol.Status
}

func (e ErrNotApproved) Error() string {
	return fmt.Sprintf("device returned %s", e.Status)
}

// Device opens the break-glass device when it is needed.
type Device struct {
	mu     sync.Mutex
	open   Opener
	nextID uint32
}

// New returns a Device that uses open to connect. It does not connect yet.
func New(open Opener) *Device {
	return &Device{open: open}
}

// PublicKey returns the device's Ed25519 public key. It opens the port, reads
// the key and closes the port again.
func (d *Device) PublicKey() (ed25519.PublicKey, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	conn, pub, err := d.session()
	if err != nil {
		return nil, err
	}
	closeLogged("device connection", conn)
	return pub, nil
}

// SignFor asks the device to sign data and waits for the operator's decision.
// The device's key must equal expect, or nothing is sent and ErrKeyChanged is
// returned. The label is shown on the device, such as "ssh".
func (d *Device) SignFor(expect ed25519.PublicKey, label string, data []byte) ([]byte, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	conn, pub, err := d.session()
	if err != nil {
		return nil, err
	}
	defer closeLogged("device connection", conn)
	if !bytes.Equal(pub, expect) {
		return nil, ErrKeyChanged
	}

	d.nextID++
	id := d.nextID
	frame, err := protocol.EncodeSignRequest(id, []byte(label), data)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(frame); err != nil {
		return nil, fmt.Errorf("device: write request: %w", err)
	}

	f, err := readFrame(conn, ApprovalWindow+responseSlack)
	if err != nil {
		return nil, fmt.Errorf("device: request %d: %w", id, noReply(err))
	}
	if f.Type != protocol.MsgSignResponse {
		return nil, fmt.Errorf("device: unexpected message type 0x%02x", f.Type)
	}
	resp, err := protocol.ParseSignResponse(f.Payload)
	if err != nil {
		return nil, err
	}
	if resp.RequestID != id {
		return nil, fmt.Errorf("device: response for request %d, want %d", resp.RequestID, id)
	}
	if resp.Status != protocol.StatusApproved {
		return nil, ErrNotApproved{Status: resp.Status}
	}
	return bytes.Clone(resp.Signature), nil
}

// session opens the port, discards bytes left in its input buffer and does the
// HELLO exchange. The caller closes the returned connection.
func (d *Device) session() (io.ReadWriteCloser, ed25519.PublicKey, error) {
	conn, err := d.open()
	if err != nil {
		return nil, nil, fmt.Errorf("device: open: %w", err)
	}
	if r, ok := conn.(interface{ ResetInputBuffer() error }); ok {
		if err := r.ResetInputBuffer(); err != nil {
			closeLogged("device connection", conn)
			return nil, nil, fmt.Errorf("device: clear input: %w", err)
		}
	}
	hello, err := protocol.Encode(protocol.MsgHello, nil)
	if err != nil {
		closeLogged("device connection", conn)
		return nil, nil, err
	}
	if _, err := conn.Write(hello); err != nil {
		closeLogged("device connection", conn)
		return nil, nil, fmt.Errorf("device: write HELLO: %w", err)
	}
	f, err := readFrame(conn, helloTimeout)
	if err != nil {
		closeLogged("device connection", conn)
		return nil, nil, fmt.Errorf("device: HELLO: %w", noReply(err))
	}
	if f.Type != protocol.MsgHelloResponse {
		closeLogged("device connection", conn)
		return nil, nil, fmt.Errorf("device: HELLO answered with type 0x%02x", f.Type)
	}
	pub, err := protocol.ParseHelloResponse(f.Payload)
	if err != nil {
		closeLogged("device connection", conn)
		return nil, nil, err
	}
	return conn, ed25519.PublicKey(bytes.Clone(pub)), nil
}

// noReply turns a read timeout into ErrNoReply and passes other errors on.
func noReply(err error) error {
	if errors.Is(err, errTimeout) {
		return ErrNoReply
	}
	return err
}

// readFrame reads one frame, or fails after timeout. On timeout the read keeps
// running in the background and fails once the caller closes the connection.
func readFrame(r io.Reader, timeout time.Duration) (protocol.Frame, error) {
	type result struct {
		f   protocol.Frame
		err error
	}
	ch := make(chan result, 1)
	go func() {
		f, err := protocol.SyncFrame(r)
		ch <- result{f, err}
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-ch:
		return res.f, res.err
	case <-timer.C:
		return protocol.Frame{}, errTimeout
	}
}
