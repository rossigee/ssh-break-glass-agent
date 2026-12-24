package protocol

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

type vectorFile struct {
	ProtocolVersion int `json:"protocol_version"`
	CRC             struct {
		CheckInput string `json:"check_input"`
		CheckValue string `json:"check_value"`
	} `json:"crc"`
	Vectors []struct {
		Name    string `json:"name"`
		Type    byte   `json:"type"`
		Payload string `json:"payload"`
		Frame   string `json:"frame"`
		// PayloadLength is set for vectors that are rejected on length alone.
		PayloadLength int `json:"payload_length"`
	} `json:"vectors"`
}

func TestSyncFrameSkipsLeftoverText(t *testing.T) {
	frame, err := Encode(MsgHelloResponse, []byte{ProtocolVersion})
	if err != nil {
		t.Fatal(err)
	}
	r := bytes.NewReader(append([]byte("Welcome to the CLI\r\n>: "), frame...))
	f, err := SyncFrame(r)
	if err != nil {
		t.Fatalf("SyncFrame: %v", err)
	}
	if f.Type != MsgHelloResponse || !bytes.Equal(f.Payload, []byte{ProtocolVersion}) {
		t.Fatalf("got type 0x%02x payload %x", f.Type, f.Payload)
	}
}

func TestSyncFrameRejectsBadCRC(t *testing.T) {
	frame, err := Encode(MsgHello, nil)
	if err != nil {
		t.Fatal(err)
	}
	frame[len(frame)-1] ^= 0xFF
	if _, err := SyncFrame(bytes.NewReader(frame)); !errors.Is(err, ErrFrame) {
		t.Fatalf("err = %v, want ErrFrame", err)
	}
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile("../testdata/protocol-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vf vectorFile
	if err := json.Unmarshal(raw, &vf); err != nil {
		t.Fatal(err)
	}
	return vf
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCRCCheckValue(t *testing.T) {
	vf := loadVectors(t)
	if got := CRC16([]byte(vf.CRC.CheckInput)); got != 0x29B1 {
		t.Fatalf("CRC16(%q) = 0x%04X, want 0x29B1", vf.CRC.CheckInput, got)
	}
}

func TestVectorsEncode(t *testing.T) {
	vf := loadVectors(t)
	if vf.ProtocolVersion != ProtocolVersion {
		t.Fatalf("vectors are version %d, shim speaks %d", vf.ProtocolVersion, ProtocolVersion)
	}
	for _, v := range vf.Vectors {
		if v.Name == "hello_bad_crc" || v.Name == "oversize_payload" {
			continue
		}
		t.Run(v.Name, func(t *testing.T) {
			got, err := Encode(v.Type, mustHex(t, v.Payload))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, mustHex(t, v.Frame)) {
				t.Fatalf("frame = %x, want %s", got, v.Frame)
			}
		})
	}
}

func TestVectorsRejected(t *testing.T) {
	vf := loadVectors(t)
	for _, v := range vf.Vectors {
		if v.Name != "hello_bad_crc" && v.Name != "oversize_payload" {
			continue
		}
		t.Run(v.Name, func(t *testing.T) {
			var header []byte
			if v.PayloadLength > 0 {
				header = []byte{Magic, v.Type, byte(v.PayloadLength), byte(v.PayloadLength >> 8)}
			} else {
				header = mustHex(t, v.Frame)
			}
			_, err := ReadFrame(bytes.NewReader(header))
			if !errors.Is(err, ErrFrame) {
				t.Fatalf("err = %v, want ErrFrame", err)
			}
		})
	}
}

func TestReadFrameRoundTrip(t *testing.T) {
	vf := loadVectors(t)
	for _, v := range vf.Vectors {
		if v.Name == "hello_bad_crc" || v.Name == "oversize_payload" {
			continue
		}
		t.Run(v.Name, func(t *testing.T) {
			f, err := ReadFrame(bytes.NewReader(mustHex(t, v.Frame)))
			if err != nil {
				t.Fatal(err)
			}
			if f.Type != v.Type || !bytes.Equal(f.Payload, mustHex(t, v.Payload)) {
				t.Fatalf("decoded type 0x%02x payload %x", f.Type, f.Payload)
			}
		})
	}
}

func TestEncodeLimits(t *testing.T) {
	if _, err := Encode(MsgSignRequest, make([]byte, MaxPayload+1)); err == nil {
		t.Fatal("payload over MaxPayload was accepted")
	}
	if _, err := EncodeSignRequest(1, make([]byte, MaxLabel+1), nil); err == nil {
		t.Fatal("label over MaxLabel was accepted")
	}
	if _, err := EncodeSignRequest(1, nil, make([]byte, MaxData+1)); err == nil {
		t.Fatal("data over MaxData was accepted")
	}
}

func TestParseSignResponse(t *testing.T) {
	vf := loadVectors(t)
	for _, v := range vf.Vectors {
		if v.Name != "sign_response_approved" {
			continue
		}
		resp, err := ParseSignResponse(mustHex(t, v.Payload))
		if err != nil {
			t.Fatal(err)
		}
		if resp.RequestID != 7 || resp.Status != StatusApproved || len(resp.Signature) != SignatureLen {
			t.Fatalf("parsed %+v", resp)
		}
	}
	denied := []byte{7, 0, 0, 0, byte(StatusDenied), 0xAA}
	if _, err := ParseSignResponse(denied); err == nil {
		t.Fatal("denied response with extra bytes was accepted")
	}
}
