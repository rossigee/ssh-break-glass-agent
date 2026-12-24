// Command ssh-break-glass-agent exposes a Flipper Zero break-glass key as an
// ssh-agent. Point SSH_AUTH_SOCK (or IdentityAgent) at the socket it listens on.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"go.bug.st/serial"

	"github.com/rossigee/ssh-break-glass-agent/agent"
	"github.com/rossigee/ssh-break-glass-agent/device"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

// baudRate is ignored by USB CDC serial devices, but the API requires one.
const baudRate = 115200

// systemdFirstFD is the first file descriptor systemd passes to an activated service.
const systemdFirstFD = 3

func main() {
	port := flag.String("serial", "", "serial device, for example /dev/ttyACM0 (default: find the Flipper by its USB identity)")
	socket := flag.String("socket", "", "Unix socket to listen on (required unless started by systemd socket activation)")
	showVersion := flag.Bool("version", false, "print the version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println("ssh-break-glass-agent", version)
		return
	}
	// systemd and the journal add their own timestamps.
	if os.Getenv("JOURNAL_STREAM") != "" {
		log.SetFlags(0)
	}
	if err := run(*port, *socket); err != nil {
		log.Fatal(err)
	}
}

func run(port, socket string) error {
	ln, owned, err := listener(socket)
	if err != nil {
		return err
	}
	if owned != "" {
		defer removeLogged(owned)
	}
	defer closeLogged("listener", ln)

	dev := device.New(opener(port))

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-stop
		closeLogged("listener", ln)
	}()

	a := agent.New(dev)
	log.Printf("listening on %s, device %s", ln.Addr(), describePort(port))
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		go func() {
			defer closeLogged("client connection", conn)
			if err := a.Serve(conn); !errors.Is(err, io.EOF) {
				log.Printf("client: %v", err)
			}
		}()
	}
}

// listener returns the socket to serve on. A socket passed by systemd is used
// as it is, and systemd removes it. Otherwise the agent creates socket, and
// the returned path names the file to remove on exit.
func listener(socket string) (net.Listener, string, error) {
	ln, err := activatedListener()
	if err != nil {
		return nil, "", err
	}
	if ln != nil {
		return ln, "", nil
	}
	if socket == "" {
		return nil, "", errors.New("-socket is required when the agent is not started by systemd socket activation")
	}
	if err := os.MkdirAll(filepath.Dir(socket), 0o700); err != nil {
		return nil, "", fmt.Errorf("socket directory: %w", err)
	}
	if err := clearStaleSocket(socket); err != nil {
		return nil, "", err
	}
	ln, err = net.Listen("unix", socket)
	if err != nil {
		return nil, "", fmt.Errorf("listen: %w", err)
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		closeLogged("listener", ln)
		removeLogged(socket)
		return nil, "", fmt.Errorf("socket permissions: %w", err)
	}
	return ln, socket, nil
}

// clearStaleSocket removes a socket file left by an earlier run. It refuses to
// touch a socket another agent is answering on, and any file that is not a socket.
func clearStaleSocket(socket string) error {
	info, err := os.Lstat(socket)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat %s: %w", socket, err)
	}
	if info.Mode()&fs.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a socket: remove it or choose another -socket", socket)
	}
	if conn, err := net.DialTimeout("unix", socket, time.Second); err == nil {
		closeLogged("probe connection", conn)
		return fmt.Errorf("another agent is answering on %s", socket)
	}
	if err := os.Remove(socket); err != nil {
		return fmt.Errorf("remove stale socket: %w", err)
	}
	return nil
}

// activatedListener returns the listener systemd passed to this process, or
// nil when the process was not socket-activated. It follows sd_listen_fds(3):
// the variables must name this process, and exactly one socket must be passed.
func activatedListener() (net.Listener, error) {
	pid, err := strconv.Atoi(os.Getenv("LISTEN_PID"))
	if err != nil || pid != os.Getpid() {
		return nil, nil
	}
	n, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	if err != nil || n == 0 {
		return nil, nil
	}
	if n != 1 {
		return nil, fmt.Errorf("systemd passed %d sockets, want 1", n)
	}
	if err := os.Unsetenv("LISTEN_PID"); err != nil {
		return nil, fmt.Errorf("clear LISTEN_PID: %w", err)
	}
	if err := os.Unsetenv("LISTEN_FDS"); err != nil {
		return nil, fmt.Errorf("clear LISTEN_FDS: %w", err)
	}
	f := os.NewFile(systemdFirstFD, "systemd-socket")
	defer closeLogged("systemd socket file", f)
	ln, err := net.FileListener(f)
	if err != nil {
		return nil, fmt.Errorf("systemd socket: %w", err)
	}
	return ln, nil
}

// opener returns the function the device package calls to reach the device. An
// explicit port is used as given. Otherwise the Flipper is found again on each
// open, so an unplug and replug needs no restart.
func opener(port string) device.Opener {
	return func() (io.ReadWriteCloser, error) {
		path := port
		if path == "" {
			found, err := device.FindPort(device.ByIDPattern)
			if err != nil {
				return nil, err
			}
			path = found
		}
		p, err := serial.Open(path, &serial.Mode{BaudRate: baudRate})
		if err != nil {
			return nil, explainOpenError(path, err)
		}
		return p, nil
	}
}

// explainOpenError adds the likely cause to a serial open failure.
func explainOpenError(path string, err error) error {
	var coded interface{ Code() serial.PortErrorCode }
	if errors.As(err, &coded) {
		switch coded.Code() {
		case serial.PermissionDenied:
			return fmt.Errorf("%s: permission denied: the udev rule grants the logged-in user access; check that ssh-break-glass-agent is installed and the device was replugged: %w", path, err)
		case serial.PortBusy:
			return fmt.Errorf("%s: in use by another program (the Flipper app or another terminal may hold it): %w", path, err)
		}
	}
	return fmt.Errorf("%s: %w", path, err)
}

// closeLogged closes c at the end of its use. Nothing can act on a close error
// at that point, so it is logged rather than dropped.
func closeLogged(what string, c io.Closer) {
	if err := c.Close(); err != nil {
		log.Printf("close %s: %v", what, err)
	}
}

// removeLogged removes a socket file on the way out, logging any failure.
func removeLogged(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("remove %s: %v", path, err)
	}
}

func describePort(port string) string {
	if port != "" {
		return port
	}
	return device.ByIDPattern
}
