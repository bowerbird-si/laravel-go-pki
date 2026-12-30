// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package x509

import (
	"fmt"
	"regexp"
	"strings"
)

// MaxNameConstraintComparisons matches upstream PathValidator::MAX_NAME_CONSTRAINT_COMPARISONS.
const MaxNameConstraintComparisons = 65536

var (
	reHostSyntax   = regexp.MustCompile(`^[A-Za-z0-9_*](?:[A-Za-z0-9_*-]*[A-Za-z0-9_*])?(?:\.[A-Za-z0-9_*](?:[A-Za-z0-9_*-]*[A-Za-z0-9_*])?)*$`)
	reURIAuthority = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.\-]*://([^/?#]*)`)
	reURIHostPort  = regexp.MustCompile(`^([^:]*)(?::[0-9]*)?$`)
	reIPv4Host     = regexp.MustCompile(`(?:^|\.)(?:[0-9]+|0[xX][0-9A-Fa-f]*)$`)
)

func assertSubtreeSupported(st GeneralSubtree) error {
	if st.Base == nil {
		return fmt.Errorf("%w: empty name constraint subtree", ErrPathValidation)
	}
	if st.Base.Tag() == TagIPAddress && len(st.Base.Mask()) == 0 {
		return fmt.Errorf("%w: IP constraint requires a mask", ErrPathValidation)
	}
	switch st.Base.Tag() {
	case TagDNSName, TagURI:
		if st.Base.strVal != "" {
			if _, err := assertBaseHost(st.Base.strVal, "constraint"); err != nil {
				return err
			}
		}
	case TagRFC822Name:
		if _, err := matchesEmailConstraint(st.Base.strVal, "test@example.test"); err != nil {
			return err
		}
	case TagDirectoryName, TagIPAddress:
	default:
		return fmt.Errorf("%w: name constraint of type %d is not supported", ErrPathValidation, st.Base.Tag())
	}
	if st.Min != 0 || st.Max != nil {
		return fmt.Errorf("%w: name constraint with minimum or maximum is not supported", ErrPathValidation)
	}
	return nil
}

// matchesSubtree reports whether name falls within st (used for permittedSubtrees).
func matchesSubtree(st GeneralSubtree, name *GeneralName) (bool, error) {
	if err := assertSubtreeSupported(st); err != nil {
		return false, err
	}
	if st.Base.Tag() != name.Tag() {
		return false, nil
	}
	switch st.Base.Tag() {
	case TagRFC822Name:
		return matchesEmailConstraint(st.Base.strVal, name.strVal)
	case TagDNSName:
		return matchesDNSConstraint(st.Base.strVal, name.strVal)
	case TagDirectoryName:
		ok, err := name.DirectoryName().HasPrefix(st.Base.DirectoryName())
		if err != nil {
			return false, fmt.Errorf("%w: %v", ErrPathValidation, err)
		}
		return ok, nil
	case TagURI:
		return matchesURIConstraint(st.Base.strVal, name.strVal)
	case TagIPAddress:
		return matchesIPConstraint(st.Base, name)
	default:
		return false, fmt.Errorf("%w: unsupported name constraint type %d", ErrPathValidation, st.Base.Tag())
	}
}

// intersectsSubtree reports whether any host covered by name falls within st
// (used for excludedSubtrees, handling wildcard dNSName entries).
func intersectsSubtree(st GeneralSubtree, name *GeneralName) (bool, error) {
	if st.Base == nil || st.Base.Tag() != TagDNSName || name.Tag() != TagDNSName || !strings.Contains(name.strVal, "*") {
		return matchesSubtree(st, name)
	}
	if err := assertSubtreeSupported(st); err != nil {
		return false, err
	}
	return intersectsDNSConstraint(st.Base.strVal, name.strVal)
}

func matchesDNSConstraint(base, name string) (bool, error) {
	if base == "" {
		_, err := assertHost(name, "dNSName")
		return err == nil, err
	}
	b, err := assertBaseHost(base, "dNSName constraint")
	if err != nil {
		return false, err
	}
	n, err := assertHost(name, "dNSName")
	if err != nil {
		return false, err
	}
	if strings.HasPrefix(b, ".") {
		return strings.HasSuffix(n, b), nil
	}
	return n == b || strings.HasSuffix(n, "."+b), nil
}

func intersectsDNSConstraint(base, name string) (bool, error) {
	if base == "" {
		_, err := assertHost(name, "dNSName")
		return err == nil, err
	}
	b, err := assertBaseHost(base, "dNSName constraint")
	if err != nil {
		return false, err
	}
	n, err := assertHost(name, "dNSName")
	if err != nil {
		return false, err
	}
	below := strings.HasPrefix(b, ".")
	if below {
		b = b[1:]
	}
	baseLabels := reverseStrings(strings.Split(b, "."))
	nameLabels := reverseStrings(strings.Split(n, "."))
	need := len(baseLabels)
	if below {
		need++
	}
	if len(nameLabels) < need {
		return false, nil
	}
	for i, bl := range baseLabels {
		if !labelCovers(nameLabels[i], bl) {
			return false, nil
		}
	}
	return true, nil
}

func labelCovers(pattern, label string) bool {
	first := strings.IndexByte(pattern, '*')
	if first < 0 {
		return pattern == label
	}
	last := strings.LastIndexByte(pattern, '*')
	prefix := pattern[:first]
	suffix := pattern[last+1:]
	return len(label) >= len(prefix)+len(suffix) &&
		strings.HasPrefix(label, prefix) &&
		strings.HasSuffix(label, suffix)
}

func matchesEmailConstraint(base, name string) (bool, error) {
	nameAt := strings.LastIndexByte(name, '@')
	if nameAt <= 0 {
		return false, ErrPathValidation
	}
	nameLocal := name[:nameAt]
	nameHost, err := assertHost(name[nameAt+1:], "rfc822Name host")
	if err != nil {
		return false, err
	}
	if strings.Contains(nameHost, "*") {
		return false, ErrPathValidation
	}
	if base == "" {
		return true, nil
	}
	baseAt := strings.LastIndexByte(base, '@')
	if baseAt == 0 || strings.Contains(base, "*") {
		return false, ErrPathValidation
	}
	if baseAt >= 0 {
		baseHost, err := assertHost(base[baseAt+1:], "rfc822Name constraint host")
		if err != nil {
			return false, err
		}
		return base[:baseAt] == nameLocal && baseHost == nameHost, nil
	}
	b, err := assertBaseHost(base, "rfc822Name constraint")
	if err != nil {
		return false, err
	}
	if strings.HasPrefix(b, ".") {
		return strings.HasSuffix(nameHost, b), nil
	}
	return nameHost == b, nil
}

func matchesURIConstraint(base, name string) (bool, error) {
	rawHost, err := extractURIHost(name)
	if err != nil {
		return false, err
	}
	if strings.Contains(rawHost, "*") {
		return false, ErrPathValidation
	}
	host, err := assertHost(rawHost, "URI host")
	if err != nil {
		return false, err
	}
	if base == "" {
		return true, nil
	}
	b, err := assertBaseHost(base, "uniformResourceIdentifier constraint")
	if err != nil {
		return false, err
	}
	if strings.HasPrefix(b, ".") {
		return strings.HasSuffix(host, b), nil
	}
	return host == b, nil
}

func extractURIHost(uri string) (string, error) {
	m := reURIAuthority.FindStringSubmatch(uri)
	if m == nil {
		return "", fmt.Errorf("%w: URI %q has no authority", ErrPathValidation, uri)
	}
	if strings.ContainsRune(uri, '\\') {
		return "", fmt.Errorf("%w: URI %q contains backslash", ErrPathValidation, uri)
	}
	parts := strings.Split(m[1], "@")
	if len(parts) > 2 {
		return "", fmt.Errorf("%w: URI %q has ambiguous userinfo", ErrPathValidation, uri)
	}
	hostPort := parts[len(parts)-1]
	if strings.HasPrefix(hostPort, "[") {
		return "", fmt.Errorf("%w: URI %q uses IP address literal host", ErrPathValidation, uri)
	}
	hp := reURIHostPort.FindStringSubmatch(hostPort)
	if hp == nil {
		return "", fmt.Errorf("%w: URI %q has malformed host/port", ErrPathValidation, uri)
	}
	if reIPv4Host.MatchString(hp[1]) {
		return "", fmt.Errorf("%w: URI %q uses numeric IPv4 host", ErrPathValidation, uri)
	}
	return hp[1], nil
}

func matchesIPConstraint(base, name *GeneralName) (bool, error) {
	bIP := base.IP().AsSlice()
	bMask := base.Mask()
	if len(bMask) != len(bIP) {
		return false, fmt.Errorf("%w: IP name constraint must include a subnet mask", ErrPathValidation)
	}
	nIP := name.IP().AsSlice()
	if len(name.Mask()) != 0 {
		return false, fmt.Errorf("%w: certificate IP address must not carry a mask", ErrPathValidation)
	}
	if len(bIP) != len(nIP) {
		return false, nil
	}
	for i := range bIP {
		if (nIP[i] & bMask[i]) != (bIP[i] & bMask[i]) {
			return false, nil
		}
	}
	return true, nil
}

func assertHost(host, what string) (string, error) {
	if host == "" || len(host) > MaxDNSNameLength || !reHostSyntax.MatchString(host) {
		return "", fmt.Errorf("%w: %s %q is not a valid host name", ErrPathValidation, what, host)
	}
	return strings.ToLower(host), nil
}

func assertBaseHost(base, what string) (string, error) {
	if strings.Contains(base, "*") {
		return "", ErrPathValidation
	}
	if strings.HasPrefix(base, ".") {
		rest, err := assertHost(base[1:], what)
		if err != nil {
			return "", err
		}
		return "." + rest, nil
	}
	return assertHost(base, what)
}

func reverseStrings(in []string) []string {
	out := make([]string, len(in))
	for i := range in {
		out[i] = in[len(in)-1-i]
	}
	return out
}
