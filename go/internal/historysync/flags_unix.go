//go:build unix

package historysync

import "syscall"

// oNoFollow opens a history file without following a final link, and without waiting on a FIFO
// planted in its place (the file is then refused as not regular).
const oNoFollow = syscall.O_NOFOLLOW | syscall.O_NONBLOCK
