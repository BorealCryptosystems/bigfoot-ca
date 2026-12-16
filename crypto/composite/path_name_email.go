package composite

import (
	"bytes"
	"net/mail"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

var pathSmtpUTF8MailboxOID = []byte{
	0x06, 0x0a, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x00, 0x12, 0x08, 0x09,
}

var pathIDNAProfile = idna.New(idna.ValidateForRegistration())

func pathValidASCIIDomain(raw string, leadingDot bool) bool {
	if leadingDot && strings.HasPrefix(raw, ".") {
		raw = raw[1:]
	}
	if raw == "" || strings.HasSuffix(raw, ".") {
		return false
	}
	for _, r := range raw {
		if r > 0x7f || r == 0 {
			return false
		}
	}
	canonical, err := pathIDNAProfile.ToASCII(strings.ToLower(raw))
	return err == nil && strings.EqualFold(canonical, raw)
}

func pathValidMailbox(raw string, international bool) bool {
	if !utf8.ValidString(raw) || strings.HasPrefix(raw, "\ufeff") {
		return false
	}
	index := strings.LastIndexByte(raw, '@')
	if index <= 0 || index == len(raw)-1 {
		return false
	}
	local := raw[:index]
	if international {
		containsNonASCII := false
		for _, r := range local {
			containsNonASCII = containsNonASCII || r > 0x7f
		}
		if !containsNonASCII {
			return false
		}
	} else {
		for _, r := range local {
			if r > 0x7f {
				return false
			}
		}
	}
	if !pathValidASCIIDomain(raw[index+1:], false) {
		return false
	}
	address, err := mail.ParseAddress(raw)
	return err == nil && address.Name == "" && address.Address == raw
}

func pathReadSmtpUTF8Mailbox(encoded []byte) (pathName, error) {
	oid, rest, err := readElement(encoded)
	if err != nil || !bytes.Equal(oid.full, pathSmtpUTF8MailboxOID) {
		return pathName{}, ErrChain
	}
	value, rest, err := readElement(rest)
	if err != nil || len(rest) != 0 || value.tag != 0xa0 {
		return pathName{}, ErrChain
	}
	mailbox, rest, err := readElement(value.value)
	if err != nil || len(rest) != 0 || mailbox.tag != 0x0c ||
		!pathValidMailbox(string(mailbox.value), true) {
		return pathName{}, ErrChain
	}
	return pathName{tag: 0x81, value: bytes.Clone(mailbox.value)}, nil
}
