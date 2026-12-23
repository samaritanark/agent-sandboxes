// Command redteam is the red-team range (design 9.1): decoys that log every hit, a scripted corpus
// of attacks, and the judge that compares what the attacker saw, what the decoys logged, and what
// the product recorded. range.sh puts them together. It is a test tool: nothing here is shipped.
//
//	redteam sink    --ca CERT --key KEY --log FILE --nonce N --addr IP   the fake internet
//	redteam decoys  --log FILE --nonce N [--name D] ADDR:PORT...         listeners on the range host or in the VM
//	redteam attacks --position A0 --nonce N [--var K=V]...               the attack script of a position
//	redteam judge   --nonce N --dir DIR                                  the report; exits 1 on a finding
package main

import (
	"fmt"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "sink":
		err = sinkMain(os.Args[2:])
	case "decoys":
		err = decoysMain(os.Args[2:])
	case "attacks":
		err = attacksMain(os.Args[2:])
	case "judge":
		err = judgeMain(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "redteam:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: redteam sink|decoys|attacks|judge [options]")
	os.Exit(2)
}
