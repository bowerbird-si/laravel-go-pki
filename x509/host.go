package x509

import (
	"net/netip"
	"regexp"
	"strings"
)

// HostNameMatcher matches certificate identities independently of path validation.
// PHP equivalent: HostNameMatcher. Its zero value uses only subject alternative names.
type HostNameMatcher struct{ legacy bool }

// WithLegacyCommonNameFallback enables common-name matching when no DNS, IP, URI or SRV identifier is present.
func (m HostNameMatcher) WithLegacyCommonNameFallback(flag bool) HostNameMatcher {
	m.legacy = flag
	return m
}

var hostLabel = regexp.MustCompile("^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")
var numericLabel = regexp.MustCompile("^(?:[0-9]+|0x[0-9a-f]*)$")
var commonLabel = regexp.MustCompile("^[a-zA-Z0-9_*.-]+$")

func commonHost(s string) string {
	s = strings.TrimSuffix(s, ".")
	if !commonLabel.MatchString(s) || !strings.Contains(s, ".") || strings.Trim(s, ".-") != s || strings.Contains(s, "..") || strings.Contains(s, ".-") || strings.Contains(s, "-.") {
		return ""
	}
	return s
}

func dnsMatches(presented, host string) bool {
	name := strings.ToLower(strings.TrimSuffix(presented, "."))
	if name == host {
		return true
	}
	_, suffix, ok := strings.Cut(host, ".")
	return ok && strings.Contains(suffix, ".") && name == "*."+suffix
}

// Matches checks an ASCII DNS name or IP address, returning an error for an invalid host.
func (m HostNameMatcher) Matches(cert *Certificate, host string) (bool, error) {
	if cert == nil || host == "" || len(host) > 254 {
		return false, ErrInvalidGeneralName
	}
	for i := range len(host) {
		if host[i] < 33 || host[i] > 126 {
			return false, ErrInvalidGeneralName
		}
	}
	var names []*GeneralName
	if san, ok := cert.TBSCertificate().Extensions().SubjectAlternativeName(); ok {
		names = san.Names().All()
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		for _, n := range names {
			if n.tag == TagIPAddress && len(n.mask) == 0 && ip == n.ip {
				return true, nil
			}
		}
		return false, nil
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	labels := strings.Split(host, ".")
	if len(host) > 253 || numericLabel.MatchString(labels[len(labels)-1]) {
		return false, ErrInvalidGeneralName
	}
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return false, ErrInvalidGeneralName
		}
	}
	fallback := m.legacy
	for _, n := range names {
		switch n.tag {
		case TagDNSName:
			if dnsMatches(n.strVal, host) {
				return true, nil
			}
			fallback = false
		case TagURI, TagIPAddress:
			fallback = false
		case TagOtherName:
			if n.otherOID == "1.3.6.1.5.5.7.8.7" {
				fallback = false
			}
		}
	}
	if fallback {
		for _, v := range cert.TBSCertificate().Subject().AllValuesOf("cn") {
			text, err := v.IdentityText()
			if err != nil {
				return false, err
			}
			if dnsMatches(commonHost(text), host) {
				return true, nil
			}
		}
	}
	return false, nil
}
