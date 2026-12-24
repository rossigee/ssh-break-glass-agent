package device

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/rossigee/ssh-break-glass-agent/protocol"
)

// fakeDevice speaks the framing on the other end of a pair of pipes. It signs
// with a real Ed25519 key when the decision is APPROVED.
type fakeDevice struct {
	priv     ed25519.PrivateKey
	decide   func(data []byte) protocol.Status
	junk     []byte // written before each HELLO reply, as leftover CLI text would be
	mu       sync.Mutex
	requests []uint32 // request IDs seen, in order
}

// conn is one end of the fake link, as the host sees it.
type conn struct {
	io.Reader
	io.Writer
	closers []io.Closer
}

func (c *conn) Close() error {
	for _, cl := range c.closers {
		cl.Close()
	}
	return nil
}

// open returns a host-side connection and starts the fake device's loop.
func (f *fakeDevice) open() (io.ReadWriteCloser, error) {
	devR, hostW := io.Pipe()
	hostR, devW := io.Pipe()
	go f.loop(devR, devW)
	return &conn{Reader: hostR, Writer: hostW, closers: []io.Closer{hostW, hostR, devR, devW}}, nil
}

func (f *fakeDevice) loop(r io.ReadCloser, w io.WriteCloser) {
	for {
		fr, err := protocol.ReadFrame(r)
		if err != nil {
			return
		}
		switch fr.Type {
		case protocol.MsgHello:
			pub := f.priv.Public().(ed25519.PublicKey)
			out, _ := protocol.Encode(protocol.MsgHelloResponse, append([]byte{protocol.ProtocolVersion}, pub...))
			w.Write(append(append([]byte{}, f.junk...), out...))
		case protocol.MsgSignRequest:
			id := binary.LittleEndian.Uint32(fr.Payload[0:4])
			labelLen := int(fr.Payload[4])
			dataLen := int(binary.LittleEndian.Uint16(fr.Payload[5+labelLen:]))
			data := fr.Payload[7+labelLen : 7+labelLen+dataLen]
			f.mu.Lock()
			f.requests = append(f.requests, id)
			f.mu.Unlock()
			status := f.decide(data)
			payload := binary.LittleEndian.AppendUint32(nil, id)
			payload = append(payload, byte(status))
			if status == protocol.StatusApproved {
				payload = append(payload, ed25519.Sign(f.priv, data)...)
			}
			out, _ := protocol.Encode(protocol.MsgSignResponse, payload)
			w.Write(out)
		}
	}
}

func newFake(t *testing.T, decide func([]byte) protocol.Status) (*fakeDevice, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeDevice{priv: priv, decide: decide}, pub
}

func approveAll([]byte) protocol.Status { return protocol.StatusApproved }

func TestPublicKeyFromHello(t *testing.T) {
	fake, pub := newFake(t, approveAll)
	d := New(fake.open)
	got, err := d.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(pub) {
		t.Fatal("HELLO_RESPONSE key does not match the device key")
	}
}

func TestSignApprovedVerifies(t *testing.T) {
	fake, pub := newFake(t, approveAll)
	d := New(fake.open)
	data := []byte("session-id and userauth request")
	sig, err := d.SignFor(pub, "ssh", data)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != protocol.SignatureLen {
		t.Fatalf("signature is %d bytes", len(sig))
	}
	if !ed25519.Verify(pub, data, sig) {
		t.Fatal("signature does not verify against the device key")
	}
}

func TestSignRefusalIsReported(t *testing.T) {
	for _, status := range []protocol.Status{protocol.StatusDenied, protocol.StatusTimeout, protocol.StatusBusy, protocol.StatusBadRequest} {
		fake, pub := newFake(t, func([]byte) protocol.Status { return status })
		d := New(fake.open)
		_, err := d.SignFor(pub, "ssh", []byte("x"))
		var notApproved ErrNotApproved
		if !errors.As(err, &notApproved) || notApproved.Status != status {
			t.Fatalf("status %s: err = %v", status, err)
		}
	}
}

func TestOpenFailureIsReported(t *testing.T) {
	d := New(func() (io.ReadWriteCloser, error) { return nil, errors.New("no such port") })
	if _, err := d.PublicKey(); err == nil {
		t.Fatal("expected an error when the port cannot be opened")
	}
}

func TestKeyChangeStopsSigning(t *testing.T) {
	fake, _ := newFake(t, approveAll)
	other, _, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	d := New(fake.open)
	if _, err := d.SignFor(other, "ssh", []byte("data")); !errors.Is(err, ErrKeyChanged) {
		t.Fatalf("err = %v, want ErrKeyChanged", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.requests) != 0 {
		t.Fatalf("device was asked to sign %d times with a different key", len(fake.requests))
	}
}

func TestUnpluggedThenReplugged(t *testing.T) {
	fake, pub := newFake(t, approveAll)
	plugged := false
	d := New(func() (io.ReadWriteCloser, error) {
		if !plugged {
			return nil, errors.New("no device")
		}
		return fake.open()
	})
	if _, err := d.PublicKey(); err == nil {
		t.Fatal("expected an error while unplugged")
	}
	plugged = true
	if _, err := d.SignFor(pub, "ssh", []byte("data")); err != nil {
		t.Fatalf("after replug: %v", err)
	}
}

func TestLeftoverTextBeforeHelloIsSkipped(t *testing.T) {
	fake, pub := newFake(t, approveAll)
	fake.junk = []byte("Welcome to Flipper Zero Command Line Interface!\r\n>: ")
	d := New(fake.open)
	got, err := d.PublicKey()
	if err != nil {
		t.Fatalf("leftover text broke HELLO: %v", err)
	}
	if string(got) != string(pub) {
		t.Fatal("wrong key after skipping leftover text")
	}
}

func TestSilentDeviceReportsNoReply(t *testing.T) {
	// The reader never produces data. The writer discards the HELLO, so the
	// only thing that can end the exchange is the HELLO timeout.
	d := New(func() (io.ReadWriteCloser, error) {
		r, rw := io.Pipe()
		t.Cleanup(func() { rw.Close() })
		return &conn{Reader: r, Writer: io.Discard, closers: []io.Closer{r}}, nil
	})
	if _, err := d.PublicKey(); !errors.Is(err, ErrNoReply) {
		t.Fatalf("err = %v, want ErrNoReply", err)
	}
}

func TestFindPortMatchesOnePort(t *testing.T) {
	dir := t.TempDir()
	port := filepath.Join(dir, "usb-Flipper_Devices_Inc._Flipper_R4gym0r_flip_R4gym0r-if00")
	if err := os.WriteFile(port, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "usb-STMicroelectronics_Other-if00")
	if err := os.WriteFile(other, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := FindPort(filepath.Join(dir, "usb-Flipper_Devices_Inc.*-if00"))
	if err != nil {
		t.Fatal(err)
	}
	if got != port {
		t.Fatalf("FindPort = %s, want %s", got, port)
	}
}

func TestFindPortNoneIsNoPort(t *testing.T) {
	_, err := FindPort(filepath.Join(t.TempDir(), "usb-Flipper_Devices_Inc.*-if00"))
	if !errors.Is(err, ErrNoPort) {
		t.Fatalf("err = %v, want ErrNoPort", err)
	}
}

func TestFindPortTwoIsAnError(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"usb-Flipper_Devices_Inc.a-if00", "usb-Flipper_Devices_Inc.b-if00"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, err := FindPort(filepath.Join(dir, "usb-Flipper_Devices_Inc.*-if00"))
	if err == nil || errors.Is(err, ErrNoPort) {
		t.Fatalf("err = %v, want an error naming both ports", err)
	}
}

func TestRequestsAreSerialised(t *testing.T) {
	fake, pub := newFake(t, approveAll)
	d := New(fake.open)
	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			data := []byte("request")
			sig, err := d.SignFor(pub, "ssh", data)
			if err == nil && !ed25519.Verify(pub, data, sig) {
				err = errors.New("bad signature")
			}
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for i, id := range fake.requests {
		if id != uint32(i+1) {
			t.Fatalf("request %d has id %d, want %d", i, id, i+1)
		}
	}
}
