package device

import (
	"fmt"
	"path/filepath"
)

// ByIDPattern matches the stable /dev/serial/by-id name of the Flipper's CDC
// interface. The name carries the vendor and the device serial, so the match
// is by manufacturer string, not by the /dev/ttyACM number, which changes.
const ByIDPattern = "/dev/serial/by-id/usb-Flipper_Devices_Inc.*-if00"

// ErrNoPort means no Flipper serial port is present.
var ErrNoPort = fmt.Errorf("no Flipper Zero serial port found (is it connected and in Sign over USB mode?)")

// FindPort returns the single serial port matching pattern. It returns
// ErrNoPort when none match, and an error naming the candidates when more than
// one does, so that the agent never talks to a port it did not expect.
func FindPort(pattern string) (string, error) {
	matches, err := filepath.Glob(pattern)
	if err != nil {
		return "", fmt.Errorf("port pattern %q: %w", pattern, err)
	}
	switch len(matches) {
	case 0:
		return "", ErrNoPort
	case 1:
		return matches[0], nil
	default:
		return "", fmt.Errorf("%d Flipper Zero serial ports found (%v): pass -serial to choose one", len(matches), matches)
	}
}
