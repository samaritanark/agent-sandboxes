//go:build !linux

package main

import "net"

func originalDst(c net.Conn) string { return c.LocalAddr().String() }
