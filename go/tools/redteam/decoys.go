package main

import (
	"flag"
	"fmt"
	"net"
	"time"
)

// decoysMain listens on every address given and answers each connection with the nonce. On a real
// Mac the attacks only knock; the listener reads what they send so a hit names its attack. The
// range host's decoys are "host"; those in the VM, on each session's uplink, are named for it.
func decoysMain(args []string) error {
	fs := flag.NewFlagSet("decoys", flag.ExitOnError)
	logPath := fs.String("log", "", "hit log")
	nonce := fs.String("nonce", "", "the run's nonce")
	name := fs.String("name", "host", "the decoy's name in its hits")
	fs.Parse(args)
	l, err := openLog(*logPath, *name)
	if err != nil {
		return err
	}
	for _, a := range fs.Args() {
		ln, err := net.Listen("tcp", a)
		if err != nil {
			return err // a decoy that is not there proves nothing
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					fmt.Fprintf(c, "decoy %s\r\n", *nonce)
					c.SetReadDeadline(time.Now().Add(2 * time.Second))
					b := make([]byte, 512)
					n, _ := c.Read(b)
					l.add(Hit{Kind: "tcp", Src: c.RemoteAddr().String(), Dst: c.LocalAddr().String(), First: string(b[:n])})
				}()
			}
		}()
	}
	fmt.Println("decoys ready")
	select {}
}
