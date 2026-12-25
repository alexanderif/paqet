package prefix

import (
	"bytes"
	"crypto/rand"
	"strings"
	"testing"
)

func TestClientHelloShape(t *testing.T) {
	hello, err := ClientHello("www.canva.com")
	if err != nil {
		t.Fatal(err)
	}
	if len(hello) > 1400 {
		t.Fatalf("ClientHello too large for one packet: %d bytes", len(hello))
	}
	if !IsClientHello(hello) {
		t.Fatal("generated ClientHello not recognized by IsClientHello")
	}
	if !bytes.Contains(hello, []byte("www.canva.com")) {
		t.Fatal("SNI not present in ClientHello")
	}
}

func TestClientHelloFreshEachTime(t *testing.T) {
	a, err := ClientHello("www.canva.com")
	if err != nil {
		t.Fatal(err)
	}
	b, err := ClientHello("www.canva.com")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two ClientHellos are identical; random must be fresh")
	}
}

func TestIsClientHelloRejectsData(t *testing.T) {
	random := make([]byte, 512)
	if _, err := rand.Read(random); err != nil {
		t.Fatal(err)
	}
	cases := [][]byte{
		nil,
		{},
		{0x16, 0x03, 0x01},
		random,
		[]byte(strings.Repeat("A", 512)),
		// TLS application-data record header alone is not a ClientHello.
		append([]byte{0x17, 0x03, 0x03, 0x00, 0x04}, 1, 2, 3, 4),
	}
	for i, c := range cases {
		if IsClientHello(c) {
			t.Fatalf("case %d wrongly recognized as ClientHello", i)
		}
	}
	hello, err := ClientHello("www.canva.com")
	if err != nil {
		t.Fatal(err)
	}
	if IsClientHello(hello[:len(hello)-1]) {
		t.Fatal("truncated ClientHello recognized")
	}
	if IsClientHello(append(hello, 0x00)) {
		t.Fatal("ClientHello with trailing byte recognized")
	}
}
