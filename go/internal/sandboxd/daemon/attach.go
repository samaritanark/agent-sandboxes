package daemon

// Attaching a terminal (design 5.4.3 items 1 and 4). As in v2, where `kubectl exec -it` ran the
// agent in a pod whose own process slept, an attach runs a command in the session's agent
// microVM as the microVM's process runs (its user, environment, and confinement), with the
// client's terminal as its stdio. The client hands sandboxd its stdin, stdout, and stderr over
// the socket (SCM_RIGHTS) with the request, then sends window sizes on the same connection;
// sandboxd answers with the exit status. While a terminal is attached it holds the session's
// lease; when the client goes away (its SSH connection dropped, so the policy CLI died), the
// command gets SIGHUP, then SIGKILL, and the lease grace starts.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"syscall"
	"time"
)

// AttachIO is the client's terminal.
type AttachIO struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
}

// HangupGrace is how long a detached command has between SIGHUP and SIGKILL.
const HangupGrace = 5 * time.Second

// While a terminal is attached, sandboxd asks the runtime every ProbeInterval whether the
// session's process runs, allowing ProbeTimeout for an answer. ProbeFailures unanswered probes in
// a row mean the runtime has stopped serving the session (the wedged Kata shim of 2026-11-29: the
// agent's input piled up unread and nothing told the operator): the attach ends with
// ErrRuntimeUnresponsive, and the client is free to go. Variables for the tests.
var (
	ProbeInterval = 15 * time.Second
	ProbeTimeout  = 10 * time.Second
	ProbeFailures = 3
)

// The messages an attach ends with when the command did not end it; AttachCall returns them as
// ErrSessionEnded and ErrRuntimeUnresponsive.
const (
	sessionEndedMsg = "the session was stopped while attached"
	unresponsiveMsg = "the session's runtime stopped responding"
	killTimeout     = 5 * time.Second // a kill sent to a runtime that may not answer
)

// ErrSessionEnded: the session ended (sandbox stop, its expiry, sandboxd's teardown) while the
// terminal was attached; it is gone, so there is nothing to tear down.
var ErrSessionEnded = errors.New(sessionEndedMsg)

// ErrRuntimeUnresponsive: the session's runtime stopped answering while the terminal was attached.
// The session is left as it is, recorded as running, for `sandbox stop` (or run's teardown).
var ErrRuntimeUnresponsive = errors.New(unresponsiveMsg)

// Attach runs args in session id's agent microVM with tty and stdio, until it exits; size is the
// first window size (columns, rows; zeros for none), resize carries later ones, and gone closes
// when the client goes away. It returns the command's exit status.
func (d *Daemon) Attach(ctx context.Context, id string, args []string, tty bool, stdio AttachIO, size [2]uint16, resize <-chan [2]uint16, gone <-chan struct{}) (int, error) {
	if len(args) == 0 {
		return 0, errors.New("attach needs a command")
	}
	d.mu.Lock()
	t, ok := d.live[id]
	if !ok {
		d.mu.Unlock()
		return 0, fmt.Errorf("no running session %s", id)
	}
	if d.attached == nil {
		d.attached = map[string]int{}
	}
	ended := d.ended[id]
	d.attached[id]++
	d.attachSeq++
	execID := fmt.Sprintf("attach-%d", d.attachSeq)
	t.Attached = true
	d.mu.Unlock()
	d.audit(id, "events.jsonl", "attached", map[string]any{"command": args[0], "tty": tty})
	code, sessionEnded := -1, false
	defer func() {
		detach := func(code int) {
			d.audit(id, "events.jsonl", "detached", map[string]any{"exit": code})
			d.mu.Lock()
			d.attached[id]--
			if d.attached[id] == 0 {
				now := d.now()
				t.Attached, t.LastDetached, t.LastHeartbeat = false, now, now
			}
			d.mu.Unlock()
		}
		if sessionEnded {
			// the teardown that ended the session holds d.mu until it is done; the client is
			// told now, not after it
			go detach(code)
			return
		}
		detach(code)
	}()

	d.mu.Lock()
	readable := d.readable[id]
	d.mu.Unlock()
	run := args
	if len(readable) > 0 {
		run = readableWrap(readable, args)
	}
	p, err := d.Runtime.Exec(ctx, id, execID, run, tty, stdio.Stdin, stdio.Stdout, stdio.Stderr)
	if err != nil && len(readable) > 0 && noShell(err) {
		// an image without a shell: the readable secrets are files only (<VAR>_FILE)
		d.audit(id, "events.jsonl", "secret_readable_file_only", map[string]any{"env_vars": readable})
		p, err = d.Runtime.Exec(ctx, id, execID+"-noshell", args, tty, stdio.Stdin, stdio.Stdout, stdio.Stderr)
	}
	if err != nil {
		d.logf("session %s: attach: %v", id, err)
		return 0, errors.New("attach: " + firstLine(err)) // Kata appends a stack backtrace

	}
	if size[0] > 0 && size[1] > 0 {
		p.Resize(ctx, uint32(size[0]), uint32(size[1]))
	}
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		c, err := p.Wait(context.WithoutCancel(ctx))
		done <- result{c, err}
	}()
	// kill signals the command without waiting on a runtime that may not answer.
	kill1 := func(sig syscall.Signal) {
		go func() {
			kctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), killTimeout)
			defer cancel()
			p.Kill(kctx, sig)
		}()
	}
	probeTimeout, probeFailures := ProbeTimeout, ProbeFailures
	probe := time.NewTicker(ProbeInterval)
	defer probe.Stop()
	probed := make(chan bool, 1) // one probe in flight: true when it was answered
	inFlight, unanswered := false, 0
	var kill <-chan time.Time
	for {
		select {
		case <-probe.C:
			if inFlight { // the last one is still waiting: that counts as unanswered too
				unanswered++
			} else {
				inFlight = true
				go func() {
					pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), probeTimeout)
					defer cancel()
					_, err := d.Runtime.Running(pctx, id)
					probed <- pctx.Err() == nil || err == nil
				}()
			}
		case ok := <-probed:
			inFlight = false
			if ok {
				unanswered = 0
			} else {
				unanswered++
			}
		case <-ended:
			d.logf("session %s: ended while attached; detaching", id)
			kill1(syscall.SIGKILL)
			sessionEnded = true
			return -1, ErrSessionEnded
		case sz, ok := <-resize:
			if !ok {
				resize = nil
				continue
			}
			p.Resize(ctx, uint32(sz[0]), uint32(sz[1]))
		case <-gone:
			gone = nil
			kill1(syscall.SIGHUP)
			kill = time.After(HangupGrace)
		case <-kill:
			kill1(syscall.SIGKILL)
		case r := <-done:
			code = r.code
			return r.code, r.err
		}
		if unanswered >= probeFailures {
			d.logf("session %s: the runtime did not answer %d probes in a row; detaching", id, unanswered)
			d.audit(id, "events.jsonl", "runtime_unresponsive", map[string]any{"probes": unanswered})
			return -1, ErrRuntimeUnresponsive
		}
	}
}
