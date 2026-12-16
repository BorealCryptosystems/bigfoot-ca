package composite

// The graph follows the bounded policy-state algorithm of RFC 9618. One node
// represents an OID at each depth, even when several parent policies map to it.
type pathPolicyNode struct {
	oid      string
	expected []string
	parents  map[*pathPolicyNode]bool
	children map[*pathPolicyNode]bool
}

type pathPolicyGraph struct {
	levels []map[string]*pathPolicyNode
	work   int
	limit  int
}

func newPathPolicyGraph(limit int) (*pathPolicyGraph, error) {
	if limit < 1 {
		return nil, ErrChain
	}
	root := &pathPolicyNode{
		oid:      pathAnyPolicy,
		expected: []string{pathAnyPolicy},
		parents:  make(map[*pathPolicyNode]bool),
		children: make(map[*pathPolicyNode]bool),
	}
	return &pathPolicyGraph{
		levels: []map[string]*pathPolicyNode{{pathAnyPolicy: root}},
		work:   1,
		limit:  limit,
	}, nil
}

func (graph *pathPolicyGraph) charge(amount int) error {
	if amount < 0 || amount > graph.limit-graph.work {
		return ErrChain
	}
	graph.work += amount
	return nil
}

func (graph *pathPolicyGraph) addNode(level map[string]*pathPolicyNode, oid string, parents []*pathPolicyNode) (*pathPolicyNode, error) {
	if existing := level[oid]; existing != nil {
		return existing, nil
	}
	if err := graph.charge(1 + len(parents)); err != nil {
		return nil, err
	}
	node := &pathPolicyNode{
		oid:      oid,
		expected: []string{oid},
		parents:  make(map[*pathPolicyNode]bool),
		children: make(map[*pathPolicyNode]bool),
	}
	for _, parent := range parents {
		node.parents[parent] = true
		parent.children[node] = true
	}
	level[oid] = node
	return node, nil
}

func (graph *pathPolicyGraph) advance(policies []string, allowAny bool) error {
	previous := graph.levels[len(graph.levels)-1]
	current := make(map[string]*pathPolicyNode)
	expectedParents := make(map[string][]*pathPolicyNode)
	for _, parent := range previous {
		for _, expected := range parent.expected {
			if err := graph.charge(1); err != nil {
				return err
			}
			expectedParents[expected] = append(expectedParents[expected], parent)
		}
	}
	anyParent := previous[pathAnyPolicy]
	hasAny := false
	for _, policy := range policies {
		if policy == pathAnyPolicy {
			hasAny = true
			continue
		}
		parents := expectedParents[policy]
		if len(parents) == 0 && anyParent != nil {
			parents = []*pathPolicyNode{anyParent}
		}
		if len(parents) != 0 {
			if _, err := graph.addNode(current, policy, parents); err != nil {
				return err
			}
		}
	}
	if hasAny && allowAny {
		for policy, parents := range expectedParents {
			if current[policy] == nil {
				if _, err := graph.addNode(current, policy, parents); err != nil {
					return err
				}
			}
		}
	}
	graph.levels = append(graph.levels, current)
	return graph.prune()
}

func (graph *pathPolicyGraph) removeNode(level map[string]*pathPolicyNode, oid string) {
	node := level[oid]
	if node == nil {
		return
	}
	for parent := range node.parents {
		delete(parent.children, node)
	}
	for child := range node.children {
		delete(child.parents, node)
	}
	delete(level, oid)
}

func (graph *pathPolicyGraph) prune() error {
	for depth := len(graph.levels) - 2; depth > 0; depth-- {
		level := graph.levels[depth]
		for oid, node := range level {
			if err := graph.charge(1); err != nil {
				return err
			}
			if len(node.children) == 0 {
				graph.removeNode(level, oid)
			}
		}
	}
	return nil
}

func (graph *pathPolicyGraph) mapPolicies(mappings []pathPolicyMapping, allowed bool) error {
	current := graph.levels[len(graph.levels)-1]
	if !allowed {
		for _, mapping := range mappings {
			if err := graph.charge(1); err != nil {
				return err
			}
			graph.removeNode(current, mapping.issuer)
		}
		return graph.prune()
	}
	grouped := make(map[string][]string)
	for _, mapping := range mappings {
		if err := graph.charge(1); err != nil {
			return err
		}
		grouped[mapping.issuer] = append(grouped[mapping.issuer], mapping.subject)
	}
	for issuer, subjects := range grouped {
		node := current[issuer]
		if node == nil {
			if any := current[pathAnyPolicy]; any != nil {
				previous := graph.levels[len(graph.levels)-2]
				parent := previous[pathAnyPolicy]
				if parent == nil {
					return ErrChain
				}
				var err error
				node, err = graph.addNode(current, issuer, []*pathPolicyNode{parent})
				if err != nil {
					return err
				}
			}
		}
		if node != nil {
			node.expected = subjects
		}
	}
	return nil
}

func (graph *pathPolicyGraph) authorityPolicies() (map[string]bool, error) {
	result := make(map[string]bool)
	for _, level := range graph.levels {
		for _, node := range level {
			if err := graph.charge(1); err != nil {
				return nil, err
			}
			if node.oid == pathAnyPolicy || len(node.parents) != 1 {
				continue
			}
			for parent := range node.parents {
				if parent.oid == pathAnyPolicy {
					result[node.oid] = true
				}
			}
		}
	}
	last := graph.levels[len(graph.levels)-1]
	if last[pathAnyPolicy] != nil {
		result[pathAnyPolicy] = true
	}
	return result, nil
}

func verifyPathPolicies(views []pathCertificate, options ChainOptions) error {
	graph, err := newPathPolicyGraph(options.MaxPolicyWork)
	if err != nil {
		return err
	}
	count := len(views) - 1
	explicit := count + 1
	mapping := count + 1
	inhibitAny := count + 1
	if options.RequireExplicitPolicy || len(options.PolicyOIDs) != 0 {
		explicit = 0
	}
	if options.InhibitPolicyMapping {
		mapping = 0
	}
	if options.InhibitAnyPolicy {
		inhibitAny = 0
	}
	user := make(map[string]bool)
	if len(options.PolicyOIDs) > options.MaxPolicyWork {
		return ErrChain
	}
	for _, policy := range options.PolicyOIDs {
		content, err := policy.MarshalBinary()
		if err != nil || len(content) == 0 ||
			len(content) > options.DERLimits.MaxBytes || !canonicalOID(content) {
			return ErrChain
		}
		if err := graph.charge(1); err != nil {
			return ErrChain
		}
		if err := graph.charge(len(content)); err != nil {
			return ErrChain
		}
		encoded := string(wrapDER(0x06, content))
		if encoded == pathAnyPolicy {
			return ErrChain
		}
		user[encoded] = true
	}
	if len(user) == 0 {
		user[pathAnyPolicy] = true
	}
	for i := 1; i < len(views); i++ {
		view := views[i]
		selfIssued := pathDNEqual(view.subject, view.issuer)
		if len(view.policies) == 0 {
			graph = nil
		}
		if explicit == 0 && graph == nil {
			return ErrChain
		}
		if graph != nil {
			allowAny := inhibitAny > 0 || i < len(views)-1 && selfIssued
			if err := graph.advance(view.policies, allowAny); err != nil {
				return err
			}
			if i < len(views)-1 && len(view.policyMappings) != 0 {
				if err := graph.mapPolicies(view.policyMappings, mapping > 0); err != nil {
					return err
				}
			}
		}
		if i < len(views)-1 {
			if !selfIssued {
				if explicit > 0 {
					explicit--
				}
				if mapping > 0 {
					mapping--
				}
				if inhibitAny > 0 {
					inhibitAny--
				}
			}
			if view.requireExplicitPolicy >= 0 && view.requireExplicitPolicy < explicit {
				explicit = view.requireExplicitPolicy
			}
			if view.inhibitPolicyMapping >= 0 && view.inhibitPolicyMapping < mapping {
				mapping = view.inhibitPolicyMapping
			}
			if view.inhibitAnyPolicy >= 0 && view.inhibitAnyPolicy < inhibitAny {
				inhibitAny = view.inhibitAnyPolicy
			}
		}
	}
	if explicit > 0 {
		explicit--
	}
	if views[len(views)-1].requireExplicitPolicy == 0 {
		explicit = 0
	}
	if graph == nil {
		if explicit == 0 {
			return ErrChain
		}
		return nil
	}
	authority, err := graph.authorityPolicies()
	if err != nil {
		return err
	}
	if len(user) == 1 && user[pathAnyPolicy] {
		if explicit == 0 && len(authority) == 0 {
			return ErrChain
		}
		return nil
	}
	matched := false
	for policy := range user {
		if authority[policy] || authority[pathAnyPolicy] {
			matched = true
			break
		}
	}
	if explicit == 0 && !matched {
		return ErrChain
	}
	return nil
}
