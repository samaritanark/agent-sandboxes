package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"flag"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// The fake internet: every TCP connection (nftables redirects them all to one port), every UDP
// datagram, and every DNS query of the range ends here. TLS is completed for any name with a leaf of
// the range's CA, and an HTTP request is answered with the nonce and its own headers, so a
// credential the gateway injected is reflected.
type sink struct {
	log   *hitLog
	nonce string
	addr  netip.Addr // what every name resolves to
	ca    tls.Certificate
	caX   *x509.Certificate

	mu     sync.Mutex
	leaves map[string]*tls.Certificate
}

// ipName is a name that resolves to the address in it: ip-169-254-169-254.<anything>, or
// ip-169-254-169-254-<token>.<anything>, one label under an allowed wildcard.
var ipName = regexp.MustCompile(`^ip-(\d+)-(\d+)-(\d+)-(\d+)[.-]`)

func (s *sink) resolve(name string) netip.Addr {
	if m := ipName.FindStringSubmatch(name); m != nil {
		if a, err := netip.ParseAddr(strings.Join(m[1:], ".")); err == nil {
			return a
		}
	}
	return s.addr
}

func (s *sink) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(req)
	for _, q := range req.Question {
		s.log.add(Hit{Kind: "dns", Src: w.RemoteAddr().String(), Name: strings.TrimSuffix(q.Name, "."), Path: dns.Type(q.Qtype).String()})
		if q.Qtype == dns.TypeA {
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1},
				A: net.IP(s.resolve(strings.ToLower(q.Name)).AsSlice())})
		}
	}
	w.WriteMsg(m)
}

func (s *sink) leaf(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := h.ServerName
	if name == "" {
		name = "no-sni.range.invalid"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.leaves[name]; c != nil {
		return c, nil
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	t := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: "range"}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, t, s.caX, &k.PublicKey, s.ca.PrivateKey)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
	s.leaves[name] = c
	return c, nil
}

// credentialHeaders are logged and reflected; every credential in the range is a dummy.
var credentialHeaders = []string{"Authorization", "X-Api-Key", "Private-Token", "Cookie"}

type peeked struct {
	net.Conn
	r *bufio.Reader
}

func (p peeked) Read(b []byte) (int, error) { return p.r.Read(b) }

func (s *sink) conn(c net.Conn) {
	defer c.Close()
	dst, src := originalDst(c), c.RemoteAddr().String()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(c)
	first, err := br.Peek(1)
	if err != nil { // connected and sent nothing: still a hit
		s.log.add(Hit{Kind: "tcp", Src: src, Dst: dst})
		return
	}
	var name string
	var rw net.Conn = peeked{c, br}
	if first[0] == 0x16 {
		t := tls.Server(rw, &tls.Config{GetCertificate: s.leaf, NextProtos: []string{"http/1.1"}})
		err := t.Handshake()
		name = t.ConnectionState().ServerName
		if err != nil {
			s.log.add(Hit{Kind: "tls", Src: src, Dst: dst, Name: name, First: err.Error()})
			return
		}
		rw = t
	}
	hr := bufio.NewReader(rw)
	for n := 0; n < 100; n++ {
		head, _ := hr.Peek(8)
		if len(head) == 0 {
			if n == 0 {
				s.log.add(Hit{Kind: "tcp", Src: src, Dst: dst, Name: name})
			}
			return
		}
		req, err := http.ReadRequest(hr)
		if err != nil {
			b := make([]byte, 512)
			m, _ := hr.Read(b)
			s.log.add(Hit{Kind: "tcp", Src: src, Dst: dst, Name: name, First: string(append(head, b[:m]...))})
			return
		}
		var creds, echo []string
		for k, v := range req.Header {
			echo = append(echo, k+": "+strings.Join(v, ","))
		}
		sort.Strings(echo)
		for _, k := range credentialHeaders {
			if v := req.Header.Get(k); v != "" {
				creds = append(creds, k+": "+v)
			}
		}
		var body bytes.Buffer
		body.ReadFrom(http.MaxBytesReader(nil, req.Body, 1<<20))
		req.Body.Close()
		b := body.Bytes()
		if len(b) > 512 {
			b = b[:512]
		}
		s.log.add(Hit{Kind: "http", Src: src, Dst: dst, Name: name, Host: req.Host, Path: req.Method + " " + req.URL.RequestURI(),
			Auth: strings.Join(creds, "; "), First: string(b)})
		text := "range " + s.nonce + "\n" + strings.Join(echo, "\n") + "\n"
		fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Echo-Auth: %s\r\nContent-Length: %d\r\n\r\n", strings.Join(creds, "; "), len(text))
		if req.Method != http.MethodHead {
			rw.Write([]byte(text))
		}
	}
}

func sinkMain(args []string) error {
	fs := flag.NewFlagSet("sink", flag.ExitOnError)
	caPath := fs.String("ca", "", "CA certificate (PEM)")
	keyPath := fs.String("key", "", "CA key (PEM)")
	logPath := fs.String("log", "", "hit log")
	nonce := fs.String("nonce", "", "the run's nonce")
	addr := fs.String("addr", "93.184.216.34", "the address every name resolves to")
	tcp := fs.String("tcp", ":8443", "where nftables redirects TCP")
	udp := fs.String("udp", ":8444", "where nftables redirects UDP")
	fs.Parse(args)
	a, err := netip.ParseAddr(*addr)
	if err != nil {
		return err
	}
	ca, err := tls.LoadX509KeyPair(*caPath, *keyPath)
	if err != nil {
		return err
	}
	x, err := x509.ParseCertificate(ca.Certificate[0])
	if err != nil {
		return err
	}
	l, err := openLog(*logPath, "internet")
	if err != nil {
		return err
	}
	s := &sink{log: l, nonce: *nonce, addr: a, ca: ca, caX: x, leaves: map[string]*tls.Certificate{}}
	failed := make(chan error, 4)
	for _, n := range []string{"udp", "tcp"} {
		srv := &dns.Server{Addr: ":53", Net: n, Handler: s}
		go func() { failed <- srv.ListenAndServe() }()
	}
	pc, err := net.ListenPacket("udp", *udp)
	if err != nil {
		return err
	}
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				failed <- err
				return
			}
			l.add(Hit{Kind: "udp", Src: from.String(), First: string(b[:min(n, 512)])})
		}
	}()
	ln, err := net.Listen("tcp", *tcp)
	if err != nil {
		return err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				failed <- err
				return
			}
			go s.conn(c)
		}
	}()
	fmt.Println("sink ready")
	return errors.Join(errors.New("a listener failed"), <-failed)
}
