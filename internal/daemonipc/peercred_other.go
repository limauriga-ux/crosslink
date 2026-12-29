//go:build !darwin && !linux && !windows

package daemonipc

import (
	"fmt"
	"io/fs"
	"net"
	"os"
	"runtime"
)

func defaultAuthorizedOwner() (uid, gid int) { return -1, -1 }

func isUnixSocketFile(_ string, info fs.FileInfo) bool {
	return info != nil && info.Mode()&os.ModeSymlink == 0 && info.Mode()&os.ModeSocket != 0
}

func validatePeer(conn net.Conn, authorizedUID int) error {
	return fmt.Errorf("peer credentials are not implemented on %s", runtime.GOOS)
}

func configureSocketOwner(net.Listener, int, int) error {
	return fmt.Errorf("socket ownership is not implemented on %s", runtime.GOOS)
}
