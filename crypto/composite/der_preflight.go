package composite

import (
	"encoding/asn1"
	"reflect"
)

// preflightTemplateValue counts input bytes before invoking encoding/asn1 on
// variable-sized template data. It walks values without copying their payloads
// and refuses cyclic pointers. Encoded output is checked separately.
func preflightTemplateValue(value any, limits DERLimits) error {
	if limits.check(0) != nil {
		return ErrDER
	}
	budget := templateBudget{limits: limits, active: make(map[uintptr]bool)}
	return budget.walk(reflect.ValueOf(value), 0)
}

type templateBudget struct {
	limits DERLimits
	bytes  int
	items  int
	visits int
	active map[uintptr]bool
}

func (budget *templateBudget) add(size int) error {
	if size < 0 || size > budget.limits.MaxBytes-budget.bytes {
		return ErrDER
	}
	budget.bytes += size
	budget.items++
	if budget.items > budget.limits.MaxElements {
		return ErrDER
	}
	return nil
}

func (budget *templateBudget) walk(value reflect.Value, depth int) error {
	if !value.IsValid() {
		return nil
	}
	// Reflection nodes are not DER elements. Bound traversal separately so a
	// tiny DAG of shared slices cannot cause exponentially many visits.
	if budget.visits >= budget.limits.MaxBytes &&
		budget.visits-budget.limits.MaxBytes >= budget.limits.MaxElements {
		return ErrDER
	}
	budget.visits++
	if depth/4 > budget.limits.MaxDepth {
		return ErrDER
	}
	switch value.Kind() {
	case reflect.Interface:
		if value.IsNil() {
			return nil
		}
		return budget.walk(value.Elem(), depth+1)
	case reflect.Ptr:
		if value.IsNil() {
			return nil
		}
		pointer := value.Pointer()
		if budget.active[pointer] {
			return ErrDER
		}
		budget.active[pointer] = true
		err := budget.walk(value.Elem(), depth+1)
		delete(budget.active, pointer)
		return err
	case reflect.String:
		return budget.add(value.Len())
	case reflect.Slice:
		if value.Type() == reflect.TypeOf(asn1.ObjectIdentifier(nil)) {
			if !value.CanInterface() {
				return ErrDER
			}
			length, err := oidContentLength(value.Interface().(asn1.ObjectIdentifier), budget.limits)
			if err != nil {
				return err
			}
			return budget.add(length)
		}
		if value.Type().Elem().Kind() == reflect.Uint8 {
			return budget.add(value.Len())
		}
		if value.Len() > budget.limits.MaxElements-budget.items {
			return ErrDER
		}
		for i := 0; i < value.Len(); i++ {
			if err := budget.walk(value.Index(i), depth+1); err != nil {
				return err
			}
		}
		return nil
	case reflect.Array:
		for i := 0; i < value.Len(); i++ {
			if err := budget.walk(value.Index(i), depth+1); err != nil {
				return err
			}
		}
		return nil
	case reflect.Struct:
		for i := 0; i < value.NumField(); i++ {
			if err := budget.walk(value.Field(i), depth+1); err != nil {
				return err
			}
		}
		return nil
	default:
		return budget.add(1)
	}
}
