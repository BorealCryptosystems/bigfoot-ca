package composite

import "bytes"

// SubjectDER returns the complete signed Name element from a CSR.
func (request *CertificateRequest) SubjectDER() []byte {
	if request == nil {
		return nil
	}
	fields, err := splitSequence(request.tbs)
	if err != nil || len(fields) != 4 {
		return nil
	}
	return bytes.Clone(fields[1].full)
}

// SerialDER, IssuerDER, ValidityDER and SubjectDER preserve the complete DER
// elements from the signed certificate, including OID arcs not representable
// by encoding/asn1.ObjectIdentifier.
func (certificate *Certificate) SerialDER() []byte {
	return certificate.tbsField(1)
}

func (certificate *Certificate) IssuerDER() []byte {
	return certificate.tbsField(3)
}

func (certificate *Certificate) ValidityDER() []byte {
	return certificate.tbsField(4)
}

func (certificate *Certificate) SubjectDER() []byte {
	return certificate.tbsField(5)
}

func (certificate *Certificate) tbsField(index int) []byte {
	if certificate == nil {
		return nil
	}
	fields, err := splitSequence(certificate.tbs)
	if err != nil || index >= len(fields) {
		return nil
	}
	return bytes.Clone(fields[index].full)
}

// IssuerDER and UpdateDER preserve the signed CRL Name and time elements.
// UpdateDER returns thisUpdate and nextUpdate as separate copies.
func (list *RevocationList) IssuerDER() []byte {
	if list == nil {
		return nil
	}
	fields, err := splitSequence(list.tbs)
	if err != nil {
		return nil
	}
	offset, err := crlVersionOffset(fields)
	if err != nil || len(fields) < offset+4 {
		return nil
	}
	return bytes.Clone(fields[offset+1].full)
}

func (list *RevocationList) UpdateDER() (thisUpdate, nextUpdate []byte) {
	if list == nil {
		return nil, nil
	}
	fields, err := splitSequence(list.tbs)
	if err != nil {
		return nil, nil
	}
	offset, err := crlVersionOffset(fields)
	if err != nil || len(fields) < offset+4 || !timeTag(fields[offset+3].tag) {
		return nil, nil
	}
	thisUpdate = bytes.Clone(fields[offset+2].full)
	nextUpdate = bytes.Clone(fields[offset+3].full)
	return thisUpdate, nextUpdate
}
