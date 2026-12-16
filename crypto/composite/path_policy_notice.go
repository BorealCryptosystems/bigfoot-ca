package composite

import "unicode/utf8"

var pathUserNoticeQualifierOID = []byte{
	0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x02, 0x02,
}

func pathValidDisplayText(text derElement) bool {
	length := 0
	switch text.tag {
	case 0x0c:
		if !utf8.Valid(text.value) {
			return false
		}
		length = utf8.RuneCount(text.value)
	case 0x16:
		length = len(text.value)
		for _, value := range text.value {
			if value > 0x7f {
				return false
			}
		}
	case 0x1a:
		length = len(text.value)
		for _, value := range text.value {
			if value < 0x20 || value > 0x7e {
				return false
			}
		}
	case 0x1e:
		if len(text.value)%2 != 0 {
			return false
		}
		length = len(text.value) / 2
		for i := 0; i < len(text.value); i += 2 {
			point := uint16(text.value[i])<<8 | uint16(text.value[i+1])
			if point >= 0xd800 && point <= 0xdfff {
				return false
			}
		}
	default:
		return false
	}
	return length >= 1 && length <= 200
}

func pathValidNoticeReference(encoded []byte) bool {
	fields, err := splitSequence(encoded)
	if err != nil || len(fields) != 2 || !pathValidDisplayText(fields[0]) {
		return false
	}
	numbers, err := splitSequence(fields[1].full)
	if err != nil {
		return false
	}
	for _, number := range numbers {
		if number.tag != 0x02 {
			return false
		}
	}
	return true
}

func pathValidUserNotice(encoded []byte) bool {
	fields, err := splitSequence(encoded)
	if err != nil || len(fields) > 2 {
		return false
	}
	if len(fields) != 0 && fields[0].tag == 0x30 {
		if !pathValidNoticeReference(fields[0].full) {
			return false
		}
		fields = fields[1:]
	}
	return len(fields) == 0 || len(fields) == 1 && pathValidDisplayText(fields[0])
}
