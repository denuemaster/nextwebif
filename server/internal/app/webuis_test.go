package app

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestListeningPorts(t *testing.T) {
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	found := false
	for _, lp := range listeningPorts() {
		if lp.port == port {
			found = lp.proc != ""
		}
	}
	if !found {
		t.Fatalf("own listening port %d not found", port)
	}
}

func TestCamWebifConf(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "oscam.conf"), []byte("[global]\nhttpport = 1\n[webif]\nhttpport = +8443\nhttpuser = x\n[dvbapi]\nenabled=1\n"), 0o644)
	c := camWebifIn([]string{dir}, "oscam")
	if c.port != 8443 || !c.https {
		t.Fatalf("%+v", c)
	}
	if !strings.Contains(camWebifIn([]string{"/nope"}, "oscam").String(), "0") {
		t.Fatal()
	}
}

func TestProbeHTTP(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer web.Close()
	tlsweb := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer tlsweb.Close()
	// a cs378x-like port: accepts the connection, answers with binary garbage
	raw, _ := net.Listen("tcp", "127.0.0.1:0")
	defer raw.Close()
	go func() {
		for {
			c, err := raw.Accept()
			if err != nil {
				return
			}
			c.Write([]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06})
			c.Close()
		}
	}()
	port := func(u string) int {
		_, p, _ := net.SplitHostPort(strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://"))
		n, _ := strconv.Atoi(p)
		return n
	}
	if got := probeHTTP(port(web.URL)); got != "http" {
		t.Fatalf("http: %q", got)
	}
	if got := probeHTTP(port(tlsweb.URL)); got != "https" {
		t.Fatalf("https: %q", got)
	}
	if got := probeHTTP(raw.Addr().(*net.TCPAddr).Port); got != "" {
		t.Fatalf("raw: %q", got)
	}
}

func TestCamConfWithoutWebif(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "oscam.conf"), []byte("[global]\nlogfile = /tmp/oscam.log\n[cs378x]\nport = 15000\n"), 0o644)
	c := camWebifIn([]string{dir}, "oscam")
	if !c.found || c.port != 0 {
		t.Fatalf("%+v", c)
	}
}
