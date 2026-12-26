package authority

import (
	"crypto/x509/pkix"
	"encoding/asn1"
)

// RFC 5280, 5.2.5
type distributionPoint struct {
	DistributionPoint          distributionPointName `asn1:"optional,tag:0"`
	OnlyContainsUserCerts      bool                  `asn1:"optional,tag:1"`
	OnlyContainsCACerts        bool                  `asn1:"optional,tag:2"`
	OnlySomeReasons            asn1.BitString        `asn1:"optional,tag:3"`
	IndirectCRL                bool                  `asn1:"optional,tag:4"`
	OnlyContainsAttributeCerts bool                  `asn1:"optional,tag:5"`
}

type distributionPointName struct {
	FullName     []asn1.RawValue  `asn1:"optional,tag:0"`
	RelativeName pkix.RDNSequence `asn1:"optional,tag:1"`
}

/*
marshalDistributionPoint currently marshals only DP, citing spec
https://datatracker.ietf.org/doc/html/rfc5280#section-5.2.5:

	That is, if onlyContainsUserCerts, onlyContainsCACerts, indirectCRL, and
	onlyContainsAttributeCerts are all FALSE, then either the
	distributionPoint field or the onlySomeReasons field MUST be present.
*/
func marshalDistributionPoint(fullName string) ([]byte, error) {
	return asn1.Marshal(distributionPoint{
		DistributionPoint: distributionPointName{
			FullName: []asn1.RawValue{
				{Class: 2, Tag: 6, Bytes: []byte(fullName)},
			},
		},
	})
}

// templatingError tries to extract more information about the cause of
// an error related to (most probably) malformed template data and adds
// this to the error message.
