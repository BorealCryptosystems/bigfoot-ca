package composite

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

type pathRuneRange struct {
	first rune
	last  rune
}

func pathRuneInRanges(value rune, ranges []pathRuneRange) bool {
	index := sort.Search(len(ranges), func(i int) bool {
		return ranges[i].last >= value
	})
	return index < len(ranges) && ranges[index].first <= value
}

func pathDirectoryStringMatches(left, right []byte) bool {
	preparedLeft, ok := pathPrepareDirectoryString(left)
	if !ok {
		return false
	}
	preparedRight, ok := pathPrepareDirectoryString(right)
	return ok && preparedLeft == preparedRight
}

func pathPrepareDirectoryString(encoded []byte) (string, bool) {
	if !utf8.Valid(encoded) {
		return "", false
	}
	var mapped strings.Builder
	folder := cases.Fold()
	for _, r := range string(encoded) {
		if pathRuneInRanges(r, pathUnicode32Unassigned) {
			return "", false
		}
		switch {
		case r == 0x00ad || r == 0x1806 || r == 0x034f ||
			r >= 0x180b && r <= 0x180d ||
			r >= 0xfe00 && r <= 0xfe0f || r == 0xfffc || r == 0x200b:
			continue
		case r == '\t' || r == '\n' || r == '\v' || r == '\f' ||
			r == '\r' || r == 0x85 || unicode.Is(unicode.Z, r):
			mapped.WriteByte(' ')
		case unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r):
			continue
		case pathProhibitedDirectoryRune(r):
			return "", false
		default:
			if replacement, ok := pathUnicode32FoldExceptions[r]; ok {
				mapped.WriteString(replacement)
			} else {
				mapped.WriteString(folder.String(string(r)))
			}
		}
	}
	prepared := norm.NFKC.String(mapped.String())
	for _, r := range prepared {
		if pathRuneInRanges(r, pathUnicode32Unassigned) || pathProhibitedDirectoryRune(r) ||
			r == 0x0340 || r == 0x0341 {
			return "", false
		}
	}
	var result strings.Builder
	runes := []rune(prepared)
	meaningful := false
	pendingSpace := false
	for i, r := range runes {
		if r == ' ' && (i+1 == len(runes) || !unicode.IsMark(runes[i+1])) {
			pendingSpace = true
			continue
		}
		if !meaningful {
			result.WriteByte(' ')
		} else if pendingSpace {
			result.WriteString("  ")
		}
		result.WriteRune(r)
		meaningful = true
		pendingSpace = false
	}
	if !meaningful {
		return "  ", true
	}
	result.WriteByte(' ')
	return result.String(), true
}

func pathProhibitedDirectoryRune(r rune) bool {
	return unicode.Is(unicode.Co, r) || unicode.Is(unicode.Cs, r) ||
		r == utf8.RuneError || r >= 0xfdd0 && r <= 0xfdef ||
		r&0xffff == 0xfffe || r&0xffff == 0xffff
}
