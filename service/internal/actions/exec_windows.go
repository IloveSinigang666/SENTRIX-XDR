//go:build windows

package actions

// Small Windows plumbing shared by the direct executor and the helper:
// process output capture and SDDL-restricted file creation.

import (
	"fmt"
	"os/exec"
	"unsafe"

	"golang.org/x/sys/windows"
)

func osCommand(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &windows.SysProcAttr{HideWindow: true}
	return cmd
}

// writeRestricted creates (or replaces) a file readable only by SYSTEM and
// the Administrators group - the vault key must not be readable by other
// local users.
func writeRestricted(path string, data []byte) error {
	sddl := "D:P(A;;FA;;;SY)(A;;FA;;;BA)"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("sddl: %w", err)
	}
	sa := &windows.SecurityAttributes{Length: 0, SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))

	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	handle, err := windows.CreateFile(pathPtr,
		windows.GENERIC_WRITE, 0, sa,
		windows.CREATE_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer windows.CloseHandle(handle)

	// CREATE_ALWAYS on an existing (non-restricted) file keeps the old DACL;
	// force the restriction by reopening with the security attributes set.
	if err := windows.SetKernelObjectSecurity(handle,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, sd); err != nil {
		return fmt.Errorf("set dacl: %w", err)
	}
	written := 0
	for written < len(data) {
		n, err := windows.Write(handle, data[written:])
		if err != nil {
			return err
		}
		written += n
	}
	return nil
}

// IsElevated reports whether the current process token is elevated. The
// installed service runs as LocalSystem (elevated -> direct execution);
// the console/dev service runs unelevated -> helper path.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// SpawnElevated launches exe with "runas" (UAC consent). Returns without
// waiting; the helper signals readiness by creating its pipe.
func SpawnElevated(exe, args string) error {
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(exe)
	if err != nil {
		return err
	}
	params, err := windows.UTF16PtrFromString(args)
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, params, nil, windows.SW_SHOWNORMAL)
}
