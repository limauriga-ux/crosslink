//go:build windows

package daemonipc

import (
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

const ioReparseTagAfUnix = 0x80000023

func defaultAuthorizedOwner() (uid, gid int) { return -1, -1 }

// isUnixSocketFile reports whether path/info is an AF_UNIX socket on Windows.
// Go's os.Lstat marks AF_UNIX sockets with ModeSocket on newer Go versions and
// may also set ModeIrregular/ModeSymlink on reparse points depending on the
// Windows filesystem; check the Win32 reparse tag explicitly so we never delete
// an ordinary file, directory, or symlink.
func isUnixSocketFile(path string, info fs.FileInfo) bool {
	if info == nil || info.IsDir() {
		return false
	}
	if info.Mode()&os.ModeSocket != 0 {
		return true
	}
	pathPtr, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	var findData windows.Win32finddata
	handle, err := windows.FindFirstFile(pathPtr, &findData)
	if err != nil {
		return false
	}
	_ = windows.FindClose(handle)
	if findData.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		return false
	}
	return findData.Reserved0 == ioReparseTagAfUnix
}

// validatePeer on Windows relies on the socket's protected NTFS DACL (restricted
// to SYSTEM, Administrators, and the data-root owner SID).
func validatePeer(conn net.Conn, authorizedUID int) error {
	return nil
}

// configureSocketOwner locks down the Windows AF_UNIX socket file with a
// protected DACL granting full access only to LocalSystem, Administrators, and
// the owner SID of the parent data root (the desktop user whose .crosslink
// folder holds the socket). Other local users cannot connect to the daemon.
func configureSocketOwner(ln net.Listener, uid, gid int) error {
	unixAddr, ok := ln.Addr().(*net.UnixAddr)
	if !ok || unixAddr.Name == "" {
		return fmt.Errorf("daemon listener is not a unix socket")
	}
	socketPath := unixAddr.Name
	parentDir := filepath.Dir(socketPath)

	parentSD, err := windows.GetNamedSecurityInfo(
		parentDir,
		windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION,
	)
	if err != nil {
		return fmt.Errorf("read data root owner SID: %w", err)
	}
	ownerSID, _, err := parentSD.Owner()
	if err != nil || ownerSID == nil {
		return fmt.Errorf("extract data root owner SID: %w", err)
	}

	systemSID, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		return fmt.Errorf("create SYSTEM SID: %w", err)
	}
	adminsSID, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return fmt.Errorf("create Administrators SID: %w", err)
	}

	entries := []windows.EXPLICIT_ACCESS{
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
				TrusteeValue: windows.TrusteeValueFromSID(systemSID),
			},
		},
		{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_ALIAS,
				TrusteeValue: windows.TrusteeValueFromSID(adminsSID),
			},
		},
	}
	if !ownerSID.Equals(systemSID) && !ownerSID.Equals(adminsSID) {
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: windows.GENERIC_ALL,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       windows.NO_INHERITANCE,
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_USER,
				TrusteeValue: windows.TrusteeValueFromSID(ownerSID),
			},
		})
	}

	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		return fmt.Errorf("build socket DACL: %w", err)
	}
	err = windows.SetNamedSecurityInfo(
		socketPath,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		acl,
		nil,
	)
	if err != nil {
		return fmt.Errorf("apply socket DACL: %w", err)
	}
	return nil
}
