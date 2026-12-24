// Package protocol implements the USB serial framing of the break-glass device.
// The contract is PROTOCOL.md in rossigee/ssh-break-glass (protocol version 1).
package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Magic starts every frame.
const Magic byte = 0xA5

const (
	HeaderLen       = 4
	CRCLen          = 2
	MaxPayload      = 1100
	MaxLabel        = 64
	MaxData         = 1024
	SignatureLen    = 64
	PublicKeyLen    = 32
	ProtocolVersion = 1
)

const (
	MsgHello         byte = 0x01
	MsgHelloResponse byte = 0x81
	MsgSignRequest   byte = 0x02
	MsgSignResponse  byte = 0x82
)

// Status is the result code in a SIGN_RESPONSE.
type Status byte

const (
	StatusApproved   Status = 0x00
	StatusDenied     Status = 0x01
	StatusTimeout    Status = 0x02
	StatusBadRequest Status = 0x03
	StatusBusy       Status = 0x04
)

func (s Status) String() string {
	switch s {
	case StatusApproved:
		return "APPROVED"
	case StatusDenied:
		return "DENIED"
	case StatusTimeout:
		return "TIMEOUT"
	case StatusBadRequest:
		return "BAD_REQUEST"
	case StatusBusy:
		return "BUSY"
	}
	return fmt.Sprintf("UNKNOWN(0x%02x)", byte(s))
}

// ErrFrame is returned for any frame that fails the magic, length or CRC check.
var ErrFrame = errors.New("protocol: bad frame")

// CRC16 is CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection, no final XOR.
func CRC16(data []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// Encode builds one frame. It fails if the payload is over MaxPayload.
func Encode(msgType byte, payload []byte) ([]byte, error) {
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("protocol: payload %d bytes exceeds %d", len(payload), MaxPayload)
	}
	frame := make([]byte, 0, HeaderLen+len(payload)+CRCLen)
	frame = append(frame, Magic, msgType)
	frame = binary.LittleEndian.AppendUint16(frame, uint16(len(payload)))
	frame = append(frame, payload...)
	frame = binary.LittleEndian.AppendUint16(frame, CRC16(frame))
	return frame, nil
}

// Frame is one decoded frame.
type Frame struct {
	Type    byte
	Payload []byte
}

// ReadFrame reads exactly one frame from r and checks its magic, length and CRC.
func ReadFrame(r io.Reader) (Frame, error) {
	header := make([]byte, HeaderLen)
	if _, err := io.ReadFull(r, header); err != nil {
		return Frame{}, err
	}
	if header[0] != Magic {
		return Frame{}, ErrFrame
	}
	n := int(binary.LittleEndian.Uint16(header[2:4]))
	if n > MaxPayload {
		return Frame{}, ErrFrame
	}
	rest := make([]byte, n+CRCLen)
	if _, err := io.ReadFull(r, rest); err != nil {
		return Frame{}, err
	}
	whole := append(header, rest...)
	if CRC16(whole[:HeaderLen+n]) != binary.LittleEndian.Uint16(rest[n:]) {
		return Frame{}, ErrFrame
	}
	return Frame{Type: header[1], Payload: rest[:n]}, nil
}

// SyncFrame reads one frame, first discarding any bytes before the magic byte.
// A port that was used by the firmware CLI can still hold its text output, and
// that text is not a frame. Skipping it is safe: a skipped byte is never
// accepted as a frame, and a frame still needs a valid CRC.
func SyncFrame(r io.Reader) (Frame, error) {
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(r, one); err != nil {
			return Frame{}, err
		}
		if one[0] == Magic {
			break
		}
	}
	header := make([]byte, HeaderLen)
	header[0] = Magic
	if _, err := io.ReadFull(r, header[1:]); err != nil {
		return Frame{}, err
	}
	n := int(binary.LittleEndian.Uint16(header[2:4]))
	if n > MaxPayload {
		return Frame{}, ErrFrame
	}
	rest := make([]byte, n+CRCLen)
	if _, err := io.ReadFull(r, rest); err != nil {
		return Frame{}, err
	}
	whole := append(header, rest...)
	if CRC16(whole[:HeaderLen+n]) != binary.LittleEndian.Uint16(rest[n:]) {
		return Frame{}, ErrFrame
	}
	return Frame{Type: header[1], Payload: rest[:n]}, nil
}

// EncodeSignRequest builds a SIGN_REQUEST frame.
func EncodeSignRequest(requestID uint32, label, data []byte) ([]byte, error) {
	if len(label) > MaxLabel {
		return nil, fmt.Errorf("protocol: label %d bytes exceeds %d", len(label), MaxLabel)
	}
	if len(data) > MaxData {
		return nil, fmt.Errorf("protocol: data %d bytes exceeds %d", len(data), MaxData)
	}
	payload := make([]byte, 0, 4+1+len(label)+2+len(data))
	payload = binary.LittleEndian.AppendUint32(payload, requestID)
	payload = append(payload, byte(len(label)))
	payload = append(payload, label...)
	payload = binary.LittleEndian.AppendUint16(payload, uint16(len(data)))
	payload = append(payload, data...)
	return Encode(MsgSignRequest, payload)
}

// SignResponse is a parsed SIGN_RESPONSE payload.
type SignResponse struct {
	RequestID uint32
	Status    Status
	Signature []byte // present only when Status is StatusApproved
}

// ParseSignResponse parses a SIGN_RESPONSE payload.
func ParseSignResponse(payload []byte) (SignResponse, error) {
	if len(payload) < 5 {
		return SignResponse{}, ErrFrame
	}
	resp := SignResponse{
		RequestID: binary.LittleEndian.Uint32(payload[0:4]),
		Status:    Status(payload[4]),
	}
	if resp.Status == StatusApproved {
		if len(payload) != 5+SignatureLen {
			return SignResponse{}, fmt.Errorf("protocol: approved response has %d bytes, want %d", len(payload), 5+SignatureLen)
		}
		resp.Signature = payload[5:]
	} else if len(payload) != 5 {
		return SignResponse{}, fmt.Errorf("protocol: %s response carries %d extra bytes", resp.Status, len(payload)-5)
	}
	return resp, nil
}

// ParseHelloResponse returns the public key from a HELLO_RESPONSE payload.
func ParseHelloResponse(payload []byte) ([]byte, error) {
	if len(payload) != 1+PublicKeyLen {
		return nil, fmt.Errorf("protocol: HELLO_RESPONSE has %d bytes, want %d", len(payload), 1+PublicKeyLen)
	}
	if payload[0] != ProtocolVersion {
		return nil, fmt.Errorf("protocol: device speaks version %d, this shim speaks %d", payload[0], ProtocolVersion)
	}
	return payload[1:], nil
}
