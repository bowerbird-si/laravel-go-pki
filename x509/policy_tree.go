// Ported from spomky-labs/pki-framework 1.7.0 (MIT).

package x509

import (
	"fmt"
	"slices"
)

// PolicyTree resource bounds matching upstream PolicyTree::MAX_NODES and MAX_STEPS.
const (
	MaxPolicyNodes = 5000
	MaxPolicySteps = 262144
)

type policyNode struct {
	validPolicy      string
	qualifiers       []PolicyQualifier
	expectedPolicies []string
	parent           *policyNode
	children         []*policyNode
}

func newPolicyNode(validPolicy string, qualifiers []PolicyQualifier, expected []string) *policyNode {
	return &policyNode{
		validPolicy:      validPolicy,
		qualifiers:       slices.Clone(qualifiers),
		expectedPolicies: slices.Clone(expected),
	}
}

func (n *policyNode) isAnyPolicy() bool { return n.validPolicy == OIDAnyPolicy }

func (n *policyNode) remove() {
	if n.parent == nil {
		return
	}
	p := n.parent
	for i, ch := range p.children {
		if ch == n {
			p.children = append(p.children[:i], p.children[i+1:]...)
			break
		}
	}
	n.parent = nil
}

type policyWork struct{ steps, nodes int }
type policyTree struct {
	root *policyNode

	*policyWork
}

func initialPolicyTree(work *policyWork) *policyTree {
	work.nodes++
	root := newPolicyNode(OIDAnyPolicy, nil, []string{OIDAnyPolicy})
	return &policyTree{root: root, policyWork: work}
}

func (t *policyTree) step(n int) error {
	t.steps += n
	if t.steps > MaxPolicySteps {
		return fmt.Errorf("%w: policy processing exceeded step limit (%d)", ErrPathValidation, MaxPolicySteps)
	}
	return nil
}

func (t *policyTree) addChild(parent, child *policyNode) error {
	if t.nodes >= MaxPolicyNodes {
		return fmt.Errorf("%w: policy tree exceeded maximum nodes (%d)", ErrPathValidation, MaxPolicyNodes)
	}
	child.parent = parent
	parent.children = append(parent.children, child)

	t.nodes++
	return nil
}

func (t *policyTree) nodesAtDepth(depth int) ([]*policyNode, error) {
	if t.root == nil {
		return nil, nil
	}
	level := []*policyNode{t.root}
	for d := 0; d < depth; d++ {
		var next []*policyNode
		for _, node := range level {
			if err := t.step(1); err != nil {
				return nil, err
			}
			next = append(next, node.children...)
		}
		level = next
		if len(level) == 0 {
			break
		}
	}
	return level, nil
}

func (t *policyTree) prune(maxDepth int) int {
	if t.root == nil {
		return 0
	}
	var pruneRec func(node *policyNode, depth int) bool
	pruneRec = func(node *policyNode, depth int) bool {
		if depth <= maxDepth {
			kept := node.children[:0]
			for _, ch := range node.children {
				if pruneRec(ch, depth+1) {
					kept = append(kept, ch)
				}
			}
			node.children = kept
			if len(node.children) == 0 {
				node.parent = nil
				return false
			}
		}
		return true
	}
	if !pruneRec(t.root, 0) {
		t.root = nil

		return 0
	}
	return countNodes(t.root)
}

func countNodes(n *policyNode) int {
	if n == nil {
		return 0
	}
	total := 1
	for _, ch := range n.children {
		total += countNodes(ch)
	}
	return total
}

func (t *policyTree) processPolicies(depth, pathLen, inhibitAnyPolicy int, selfIssued bool, ext *CertificatePoliciesExtension) (bool, error) {
	parents, err := t.nodesAtDepth(depth - 1)
	if err != nil {
		return false, err
	}
	expecting := make(map[string][]*policyNode)
	var anyParents []*policyNode
	for _, p := range parents {
		if p.isAnyPolicy() {
			anyParents = append(anyParents, p)
		}
		for _, ep := range p.expectedPolicies {
			if err := t.step(1); err != nil {
				return false, err
			}
			expecting[ep] = append(expecting[ep], p)
		}
	}
	for _, pol := range ext.Policies() {
		if err := t.step(1); err != nil {
			return false, err
		}
		if pol.IsAnyPolicy() {
			if !(inhibitAnyPolicy > 0 || (depth < pathLen && selfIssued)) {
				continue
			}
			for _, p := range parents {
				existing := make(map[string]bool, len(p.children))
				for _, ch := range p.children {
					existing[ch.validPolicy] = true
				}
				if err := t.step(len(p.children) + len(p.expectedPolicies)); err != nil {
					return false, err
				}
				for _, ep := range p.expectedPolicies {
					if !existing[ep] {
						if err := t.addChild(p, newPolicyNode(ep, pol.Qualifiers, []string{ep})); err != nil {
							return false, err
						}
						existing[ep] = true
					}
				}
			}
		} else {
			matches := expecting[pol.OID]
			for _, p := range matches {
				if err := t.addChild(p, newPolicyNode(pol.OID, pol.Qualifiers, []string{pol.OID})); err != nil {
					return false, err
				}
			}
			if len(matches) == 0 {
				for _, p := range anyParents {
					if err := t.addChild(p, newPolicyNode(pol.OID, pol.Qualifiers, []string{pol.OID})); err != nil {
						return false, err
					}
				}
			}
		}
	}
	if t.prune(depth-1) == 0 {
		return false, nil
	}
	return true, nil
}

func (t *policyTree) processMappings(depth, policyMapping int, cert *Certificate, ext *PolicyMappingsExtension) (bool, error) {
	if err := t.step(len(ext.mappings)); err != nil {
		return false, err
	}
	if policyMapping > 0 {
		nodes, err := t.nodesAtDepth(depth)
		if err != nil {
			return false, err
		}
		parents, err := t.nodesAtDepth(depth - 1)
		if err != nil {
			return false, err
		}
		byValid := make(map[string][]*policyNode)
		var hasAnyAtDepth bool
		for _, n := range nodes {
			byValid[n.validPolicy] = append(byValid[n.validPolicy], n)
			if n.isAnyPolicy() {
				hasAnyAtDepth = true
			}
		}
		var anyParent *policyNode
		if hasAnyAtDepth {
			for _, p := range parents {
				if p.isAnyPolicy() {
					anyParent = p
					break
				}
			}
		}
		var anyQuals []PolicyQualifier
		if cp, ok := cert.TBSCertificate().Extensions().CertificatePolicies(); ok {
			for _, p := range cp.Policies() {
				if p.IsAnyPolicy() {
					anyQuals = p.Qualifiers
					break
				}
			}
		}
		for idp, sdps := range ext.FlattenedMappings() {
			if err := t.step(1); err != nil {
				return false, err
			}
			matches := byValid[idp]
			for _, n := range matches {
				if err := t.step(len(sdps)); err != nil {
					return false, err
				}
				n.expectedPolicies = slices.Clone(sdps)
			}
			if len(matches) == 0 && anyParent != nil {
				if err := t.step(len(sdps)); err != nil {
					return false, err
				}
				if err := t.addChild(anyParent, newPolicyNode(idp, anyQuals, sdps)); err != nil {
					return false, err
				}
			}
		}
	} else if policyMapping == 0 {
		idps := make(map[string]bool)
		for _, m := range ext.Mappings() {
			idps[m.IssuerDomainPolicy] = true
		}
		nodes, err := t.nodesAtDepth(depth)
		if err != nil {
			return false, err
		}
		for _, n := range nodes {
			if idps[n.validPolicy] {
				n.remove()
			}
		}
		if t.prune(depth-1) == 0 {
			return false, nil
		}
	}
	return t.root != nil, nil
}

func (t *policyTree) calculateIntersection(depth int, userPolicySet []string) (bool, error) {
	if t.root == nil {
		return false, nil
	}
	// If user-initial-policy-set contains anyPolicy, tree stays unchanged (RFC 5280 §6.1.5(g)(ii)).
	if slices.Contains(userPolicySet, OIDAnyPolicy) {
		return true, nil
	}
	// Collect valid_policy_node_set: nodes whose ancestors all have valid_policy == anyPolicy.
	var validNodeSet []*policyNode
	var collect func(n *policyNode, ancestorsAllAny bool)
	collect = func(n *policyNode, ancestorsAllAny bool) {
		if n != t.root && ancestorsAllAny {
			validNodeSet = append(validNodeSet, n)
		}
		nextAllAny := ancestorsAllAny && n.isAnyPolicy()
		for _, ch := range slices.Clone(n.children) {
			collect(ch, nextAllAny)
		}
	}
	collect(t.root, true)

	validPolicySet := make(map[string]bool)
	for _, n := range validNodeSet {
		if n.isAnyPolicy() || slices.Contains(userPolicySet, n.validPolicy) {
			validPolicySet[n.validPolicy] = true
		} else {
			n.remove()
		}
	}

	nodesAtN, err := t.nodesAtDepth(depth)
	if err != nil {
		return false, err
	}
	parentsAtNMinus1, err := t.nodesAtDepth(depth - 1)
	if err != nil {
		return false, err
	}
	for _, n := range nodesAtN {
		if n.parent != nil && n.isAnyPolicy() {
			for _, p := range parentsAtNMinus1 {
				if p.isAnyPolicy() {
					for _, poid := range userPolicySet {
						if !validPolicySet[poid] {
							if err := t.addChild(p, newPolicyNode(poid, n.qualifiers, []string{poid})); err != nil {
								return false, err
							}
						}
					}
					break
				}
			}
			n.remove()
		}
	}
	if t.prune(depth-1) == 0 {
		return false, nil
	}
	return true, nil
}

func (t *policyTree) policiesAtDepth(depth int) []PolicyInformation {
	if t == nil || t.root == nil {
		return nil
	}
	nodes, err := t.nodesAtDepth(depth)
	if err != nil {
		return nil
	}
	out := make([]PolicyInformation, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, PolicyInformation{OID: n.validPolicy, Qualifiers: slices.Clone(n.qualifiers)})
	}
	return out
}

func (t *policyTree) anchorDomain(n int) []PolicyInformation {
	if t == nil || t.root == nil {
		return nil
	}
	parents := []*policyNode{t.root}
	seen := make(map[string]bool)
	var policies []PolicyInformation
	for depth := 1; depth <= n && len(parents) > 0; depth++ {
		var next []*policyNode
		for _, parent := range parents {
			for _, child := range parent.children {
				if child.validPolicy == OIDAnyPolicy && depth < n {
					next = append(next, child)
					continue
				}
				if !seen[child.validPolicy] {
					policies = append(policies, PolicyInformation{OID: child.validPolicy, Qualifiers: slices.Clone(child.qualifiers)})
					seen[child.validPolicy] = true
				}
			}
		}
		parents = next
	}
	return policies
}
