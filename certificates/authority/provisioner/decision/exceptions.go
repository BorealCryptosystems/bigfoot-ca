// Copyright 2026 Boreal Cryptosystems
// SPDX-License-Identifier: Apache-2.0

package decision

import "slices"

// ExceptionGrants returns owned values for inspection, including expired
// grants. Inspection never establishes permission to perform an operation.
func (p Policy) ExceptionGrants() []Exception {
	if p.Exception != nil {
		return append([]Exception{*p.Exception}, p.Exceptions...)
	}
	return slices.Clone(p.Exceptions)
}

// Clone owns every mutable policy member across authorization boundaries.
func (p Policy) Clone() Policy {
	if p.Exception != nil {
		e := *p.Exception
		p.Exception = &e
	}
	p.Exceptions = slices.Clone(p.Exceptions)
	return p
}

func (p Policy) exceptionForOperation(op Operation) *Exception {
	if p.Exception != nil {
		if len(p.Exceptions) != 0 || p.Exception.Operation != op {
			return nil
		}
		return p.Exception
	}
	if len(p.Exceptions) > 3 {
		return nil
	}
	seen := make(map[Operation]bool, len(p.Exceptions))
	var selected *Exception
	for i := range p.Exceptions {
		e := &p.Exceptions[i]
		if seen[e.Operation] {
			return nil
		}
		seen[e.Operation] = true
		if e.Operation == op {
			selected = e
		}
	}
	return selected
}
