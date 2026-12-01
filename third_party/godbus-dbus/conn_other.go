// +build !darwin

package dbus

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
)

const defaultSystemBusAddress = "unix:path=/var/run/dbus/system_bus_socket"

func getSessionBusPlatformAddress() (string, error) {
	cmd := exec.Command("dbus-launch")
	b, err := cmd.CombinedOutput()

	if err != nil {
		return "", err
	}

	// Patched (knoxctl): dbus-launch can print warning lines before the address
	// line. The original code took the first '=' and the first newline and
	// sliced between them, which panicked when the '=' came after the newline.
	// Use the first line that contains '=' instead.
	for _, line := range bytes.Split(b, []byte("\n")) {
		if i := bytes.IndexByte(line, '='); i != -1 {
			env, addr := string(line[:i]), string(line[i+1:])
			os.Setenv(env, addr)
			return addr, nil
		}
	}
	return "", errors.New("dbus: couldn't determine address of session bus")
}

func getSystemBusPlatformAddress() string {
	address := os.Getenv("DBUS_SYSTEM_BUS_ADDRESS")
	if address != "" {
		return fmt.Sprintf("unix:path=%s", address)
	}
	return defaultSystemBusAddress
}
