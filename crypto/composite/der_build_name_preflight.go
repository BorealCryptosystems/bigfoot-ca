package composite

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"reflect"
)

// Name.Names is a parsed view and ToRDNSequence never encodes it. Preflight
// only the fields that the Go encoder actually uses.
func preflightName(name pkix.Name, limits DERLimits) error {
	if limits.check(0) != nil {
		return ErrDER
	}
	budget := templateBudget{limits: limits, active: make(map[uintptr]bool)}
	groups := []struct {
		values []string
		oid    asn1.ObjectIdentifier
	}{
		{name.Country, asn1.ObjectIdentifier{2, 5, 4, 6}},
		{name.Province, asn1.ObjectIdentifier{2, 5, 4, 8}},
		{name.Locality, asn1.ObjectIdentifier{2, 5, 4, 7}},
		{name.StreetAddress, asn1.ObjectIdentifier{2, 5, 4, 9}},
		{name.PostalCode, asn1.ObjectIdentifier{2, 5, 4, 17}},
		{name.Organization, asn1.ObjectIdentifier{2, 5, 4, 10}},
		{name.OrganizationalUnit, asn1.ObjectIdentifier{2, 5, 4, 11}},
		{[]string{name.CommonName}, asn1.ObjectIdentifier{2, 5, 4, 3}},
		{[]string{name.SerialNumber}, asn1.ObjectIdentifier{2, 5, 4, 5}},
	}
	for index, group := range groups {
		if nameFieldOverridden(group.oid, name.ExtraNames) {
			continue
		}
		for _, value := range group.values {
			if value == "" && index >= 7 {
				continue
			}
			if err := budget.add(len(value)); err != nil {
				return err
			}
		}
	}
	if len(name.ExtraNames) > limits.MaxElements-budget.items {
		return ErrDER
	}
	for _, extra := range name.ExtraNames {
		length, err := oidContentLength(extra.Type, limits)
		if err != nil || budget.add(length) != nil {
			return ErrDER
		}
		if err := budget.walk(reflect.ValueOf(extra.Value), 0); err != nil {
			return err
		}
	}
	return nil
}

func nameFieldOverridden(oid asn1.ObjectIdentifier, extras []pkix.AttributeTypeAndValue) bool {
	for _, extra := range extras {
		if extra.Type.Equal(oid) {
			return true
		}
	}
	return false
}
