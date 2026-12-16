package composite

import (
	"errors"
	"testing"
)

func TestReadPathReasonFlags(t *testing.T) {
	for _, test := range []struct {
		name    string
		content []byte
		want    pathReasonMask
	}{
		{name: "one reason", content: []byte{6, 0x40}, want: 1 << 1},
		{name: "first octet", content: []byte{0, 0x7f}, want: 0xfe},
		{name: "all reasons", content: []byte{7, 0x7f, 0x80}, want: pathAllReasons},
		{name: "last reason", content: []byte{7, 0x00, 0x80}, want: 1 << 8},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := readPathReasonFlags(test.content)
			if err != nil || got != test.want {
				t.Fatalf("got mask %#x, error %v; want %#x", got, err, test.want)
			}
		})
	}
}

func TestReadPathReasonFlagsRejectsMalformed(t *testing.T) {
	for _, content := range [][]byte{
		nil,
		{0},
		{8, 0x40},
		{6, 0x00},
		{6, 0xc0},
		{7, 0x40},
		{6, 0x41},
		{7, 0x7f, 0x00},
		{6, 0x40, 0x80},
		{7, 0x7f, 0x80, 0x00},
	} {
		if got, err := readPathReasonFlags(content); got != 0 || !errors.Is(err, ErrChain) {
			t.Fatalf("accepted %x as mask %#x, error %v", content, got, err)
		}
	}
}
