package conf

import (
	"fmt"
	"strings"
)

// Prefix configures an optional first-payload prefix sent by the client
// before any KCP data on each connection. Some paths classify a flow by
// its first payload and silently drop flows that start with unknown or
// encrypted-looking data; starting the flow with a recognized protocol
// (a TLS ClientHello) lets the encrypted data that follows pass.
//
// Disabled by default: with no prefix section the client behaves exactly
// like upstream.
type Prefix struct {
	Enabled bool   `yaml:"enabled"`
	Type    string `yaml:"type"`
	SNI     string `yaml:"sni"`
	Copies  int    `yaml:"copies"`
}

func (p *Prefix) setDefaults() {
	if !p.Enabled {
		return
	}
	if p.Type == "" {
		p.Type = "tls"
	}
	if p.SNI == "" {
		p.SNI = "www.canva.com"
	}
	if p.Copies == 0 {
		p.Copies = 3
	}
}

func (p *Prefix) validate() []error {
	if !p.Enabled {
		return nil
	}
	var errors []error
	if p.Type != "tls" {
		errors = append(errors, fmt.Errorf("prefix type must be 'tls'"))
	}
	if p.Copies < 1 || p.Copies > 5 {
		errors = append(errors, fmt.Errorf("prefix copies must be between 1-5"))
	}
	if !validHostname(p.SNI) {
		errors = append(errors, fmt.Errorf("prefix sni must be a valid hostname"))
	}
	return errors
}

func validHostname(s string) bool {
	if len(s) == 0 || len(s) > 253 || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i, r := range label {
			alnum := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')
			if !alnum && !(r == '-' && i > 0 && i < len(label)-1) {
				return false
			}
		}
	}
	return strings.Contains(s, ".")
}
