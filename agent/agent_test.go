package agent

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/rossigee/ssh-break-glass-agent/device"
	"github.com/rossigee/ssh-break-glass-agent/protocol"
)

// fakeLink is a device on the other end of a pipe pair. It answers HELLO with
// its public key and answers SIGN_REQUEST with the given status.
type fakeLink struct {
	priv   ed25519.PrivateKey
	status protocol.Status
}

func (f *fakeLink) open() (io.ReadWriteCloser, error) {
	devR, hostW := io.Pipe()
	hostR, devW := io.Pipe()
	go func() {
		for {
			fr, err := protocol.ReadFrame(devR)
			if err != nil {
				return
			}
			switch fr.Type {
			case protocol.MsgHello:
				pub := f.priv.Public().(ed25519.PublicKey)
				out, _ := protocol.Encode(protocol.MsgHelloResponse, append([]byte{protocol.ProtocolVersion}, pub...))
				devW.Write(out)
			case protocol.MsgSignRequest:
				id := binary.LittleEndian.Uint32(fr.Payload[0:4])
				labelLen := int(fr.Payload[4])
				dataLen := int(binary.LittleEndian.Uint16(fr.Payload[5+labelLen:]))
				data := fr.Payload[7+labelLen : 7+labelLen+dataLen]
				payload := binary.LittleEndian.AppendUint32(nil, id)
				payload = append(payload, byte(f.status))
				if f.status == protocol.StatusApproved {
					payload = append(payload, ed25519.Sign(f.priv, data)...)
				}
				out, _ := protocol.Encode(protocol.MsgSignResponse, payload)
				devW.Write(out)
			}
		}
	}()
	return &pipeConn{Reader: hostR, Writer: hostW, closers: []io.Closer{hostW, hostR, devR, devW}}, nil
}

type pipeConn struct {
	io.Reader
	io.Writer
	closers []io.Closer
}

func (c *pipeConn) Close() error {
	for _, cl := range c.closers {
		cl.Close()
	}
	return nil
}

// client returns an ssh-agent client connected to a shim over a socket pair.
func client(t *testing.T, a *Agent) sshagent.ExtendedAgent {
	t.Helper()
	left, right := net.Pipe()
	go func() {
		defer right.Close()
		a.Serve(right)
	}()
	t.Cleanup(func() { left.Close() })
	return sshagent.NewClient(left)
}

func newLink(t *testing.T, status protocol.Status) (*fakeLink, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return &fakeLink{priv: priv, status: status}, sshPub
}

func newAgent(link *fakeLink) *Agent {
	dev := device.New(link.open)
	a := New(dev)
	a.Logf = func(string, ...any) {}
	return a
}

func TestListShowsDeviceKey(t *testing.T) {
	link, want := newLink(t, protocol.StatusApproved)
	c := client(t, newAgent(link))
	keys, err := c.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || !bytes.Equal(keys[0].Blob, want.Marshal()) {
		t.Fatalf("listed %d keys, want the device key", len(keys))
	}
}

func TestSignedByDeviceVerifies(t *testing.T) {
	link, pub := newLink(t, protocol.StatusApproved)
	c := client(t, newAgent(link))
	data := []byte("data the SSH client wants signed")
	sig, err := c.Sign(pub, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatalf("SSH library rejects the signature: %v", err)
	}
}

func TestDeniedIsAnAgentFailure(t *testing.T) {
	link, pub := newLink(t, protocol.StatusDenied)
	c := client(t, newAgent(link))
	if _, err := c.Sign(pub, []byte("data")); err == nil {
		t.Fatal("denied request returned a signature")
	}
}

func TestUnpluggedListsNoKeys(t *testing.T) {
	a := New(device.New(func() (io.ReadWriteCloser, error) {
		return nil, io.ErrClosedPipe
	}))
	a.Logf = func(string, ...any) {}
	keys, err := a.List()
	if err != nil || len(keys) != 0 {
		t.Fatalf("List() = %d keys, %v; want none and no error", len(keys), err)
	}
}

func TestDataHashMatchesDeviceLayout(t *testing.T) {
	data := []byte("data the SSH client wants signed")
	sum := sha256.Sum256(data)
	want := hex.EncodeToString(sum[:])
	got := DataHash(data)
	groups := strings.Split(got, " ")
	if len(groups) != 4 {
		t.Fatalf("DataHash = %q: %d groups, want 4", got, len(groups))
	}
	for _, g := range groups {
		if len(g) != 16 {
			t.Fatalf("group %q has %d characters, want 16", g, len(g))
		}
	}
	if strings.Join(groups, "") != want {
		t.Fatalf("DataHash = %q, want the SHA256 %s in four groups", got, want)
	}
	if got != strings.ToLower(got) {
		t.Fatal("DataHash is not lowercase")
	}
}

func TestSignLogsHashBeforeRequest(t *testing.T) {
	link, pub := newLink(t, protocol.StatusDenied)
	a := newAgent(link)
	var logged []string
	a.Logf = func(format string, args ...any) {
		logged = append(logged, fmt.Sprintf(format, args...))
	}
	data := []byte("hash me")
	c := client(t, a)
	if _, err := c.Sign(pub, data); err == nil {
		t.Fatal("denied request returned a signature")
	}
	want := DataHash(data)
	if len(logged) == 0 || !strings.Contains(logged[0], want) {
		t.Fatalf("log %q does not contain the data hash %q", logged, want)
	}
}

func TestForeignKeyIsRefused(t *testing.T) {
	link, _ := newLink(t, protocol.StatusApproved)
	a := newAgent(link)
	_, other := newLink(t, protocol.StatusApproved)
	if _, err := a.Sign(other, []byte("data")); err == nil {
		t.Fatal("signed with a key that is not the device key")
	}
}

func TestMutatingOperationsAreRefused(t *testing.T) {
	link, pub := newLink(t, protocol.StatusApproved)
	a := newAgent(link)
	if err := a.Add(sshagent.AddedKey{}); err == nil {
		t.Fatal("Add succeeded")
	}
	if err := a.Remove(pub); err == nil {
		t.Fatal("Remove succeeded")
	}
	if err := a.RemoveAll(); err == nil {
		t.Fatal("RemoveAll succeeded")
	}
	if err := a.Lock(nil); err == nil {
		t.Fatal("Lock succeeded")
	}
}
