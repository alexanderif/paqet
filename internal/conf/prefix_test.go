package conf

import "testing"

func TestPrefixDefaultsOff(t *testing.T) {
	p := Prefix{}
	p.setDefaults()
	if p.Enabled || p.Type != "" || p.Copies != 0 {
		t.Fatalf("disabled prefix must stay untouched, got %+v", p)
	}
	if errs := p.validate(); len(errs) != 0 {
		t.Fatalf("disabled prefix must validate clean, got %v", errs)
	}
}

func TestPrefixDefaultsOn(t *testing.T) {
	p := Prefix{Enabled: true}
	p.setDefaults()
	if p.Type != "tls" || p.SNI != "www.canva.com" || p.Copies != 3 {
		t.Fatalf("unexpected defaults %+v", p)
	}
	if errs := p.validate(); len(errs) != 0 {
		t.Fatalf("default prefix must validate clean, got %v", errs)
	}
}

func TestPrefixValidateRejects(t *testing.T) {
	cases := []Prefix{
		{Enabled: true, Type: "http", SNI: "www.canva.com", Copies: 3},
		{Enabled: true, Type: "tls", SNI: "www.canva.com", Copies: 0},
		{Enabled: true, Type: "tls", SNI: "www.canva.com", Copies: 6},
		{Enabled: true, Type: "tls", SNI: "not a host", Copies: 3},
		{Enabled: true, Type: "tls", SNI: "localhost", Copies: 3},
		{Enabled: true, Type: "tls", SNI: "-bad.example.com", Copies: 3},
	}
	for i, p := range cases {
		if errs := p.validate(); len(errs) == 0 {
			t.Fatalf("case %d (%+v) must not validate", i, p)
		}
	}
}
