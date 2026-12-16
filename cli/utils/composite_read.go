package utils

import (
	"bytes"
	"errors"
	"io"
	"math"
	"os"

	"github.com/BorealCryptosystems/bigfoot-ca/cli-utils/errs"
	"github.com/BorealCryptosystems/bigfoot-ca/cli/utils/internal/utfbom"
)

// StripBOMPrefix matches the byte-order marks removed by the inherited
// file readers. Test the four-byte forms first because UTF-32LE begins
// with the UTF-16LE mark.
func StripBOMPrefix(data []byte) []byte {
	for _, mark := range [][]byte{
		{0x00, 0x00, 0xfe, 0xff},
		{0xff, 0xfe, 0x00, 0x00},
		{0xef, 0xbb, 0xbf},
		{0xfe, 0xff},
		{0xff, 0xfe},
	} {
		if bytes.HasPrefix(data, mark) {
			return data[len(mark):]
		}
	}
	return data
}

// ReadCompositeFile bounds local certificate and CSR input before parsing.
// The limit also applies to stdin, whose size cannot be known in advance.
func ReadCompositeFile(name string, maxBytes int64) ([]byte, error) {
	return ReadFileWithCompositeLimit(name, maxBytes, nil)
}

// ReadFileWithCompositeLimit keeps the inherited classical file behavior.
// If the bounded prefix contains a composite certificate or CSR, the total
// input is refused before the rest of an oversized file is read. A nil
// classifier applies the limit to every input.
func ReadFileWithCompositeLimit(name string, maxBytes int64, isComposite func([]byte) bool) ([]byte, error) {
	probeBytes := CompositePEMProbeBytes
	if isComposite == nil {
		probeBytes = maxBytes
	}
	return readFileWithProfileLimits(name, maxBytes, maxBytes, probeBytes, func(prefix []byte) string {
		if isComposite == nil || isComposite(prefix) {
			return "composite"
		}
		return ""
	})
}

// ReadFileWithProfileLimits preserves the inherited unbounded classical
// reader. A bounded first PEM object selects a composite or SLH aggregate
// limit before the remaining input is read. Classification only selects a
// limit; parsing and verification must still validate the full input.
func ReadFileWithProfileLimits(name string, compositeMax, slhMax int64,
	classify func([]byte) string,
) ([]byte, error) {
	return readFileWithProfileLimits(name, compositeMax, slhMax,
		CompositePEMProbeBytes, classify)
}

func readFileWithProfileLimits(name string, compositeMax, slhMax, probeBytes int64,
	classify func([]byte) string,
) ([]byte, error) {
	if compositeMax <= 0 || compositeMax == math.MaxInt64 ||
		slhMax <= 0 || slhMax == math.MaxInt64 ||
		probeBytes <= 0 || probeBytes == math.MaxInt64 {
		return nil, errors.New("invalid certificate input limit")
	}
	if classify == nil {
		return nil, errors.New("certificate input classifier is missing")
	}
	var source io.Reader
	var closeFile func() error
	if name == "-" {
		source = stdin
	} else {
		file, err := os.Open(name)
		if err != nil {
			return nil, errs.FileError(err, name)
		}
		source = file
		closeFile = file.Close
	}
	// One maximum-size composite certificate or CSR fits in the probe. The
	// classifier never authorizes content; the owning parser does that.
	data, readErr := io.ReadAll(io.LimitReader(source, probeBytes+1))
	if readErr != nil {
		if closeFile != nil {
			readErr = errors.Join(readErr, closeFile())
		}
		return nil, errs.FileError(readErr, name)
	}
	kind := classify(data)
	limit := int64(0)
	flagName := ""
	switch kind {
	case "composite":
		limit = compositeMax
		flagName = "--composite-max-bytes"
	case "slh":
		limit = slhMax
		flagName = "--slh-max-bytes"
	case "":
	default:
		if closeFile != nil {
			readErr = closeFile()
		}
		return nil, errors.Join(errors.New("invalid certificate input classification"), readErr)
	}
	if limit > 0 && int64(len(data)) <= limit {
		var more []byte
		more, readErr = io.ReadAll(io.LimitReader(source, limit-int64(len(data))+1))
		data = append(data, more...)
	} else if limit == 0 {
		var more []byte
		more, readErr = io.ReadAll(source)
		data = append(data, more...)
	}
	if closeFile != nil {
		readErr = errors.Join(readErr, closeFile())
	}
	if readErr != nil {
		return nil, errs.FileError(readErr, name)
	}
	if limit > 0 && int64(len(data)) > limit {
		return nil, errors.New("certificate input exceeds " + flagName)
	}
	return io.ReadAll(utfbom.SkipOnly(bytes.NewReader(data)))
}
