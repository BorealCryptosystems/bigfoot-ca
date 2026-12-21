package composite

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

func pathOracleDecode(encoded string) (string, error) {
	var result strings.Builder
	for _, part := range strings.Split(encoded, ",") {
		value, err := strconv.ParseUint(part, 16, 32)
		if err != nil {
			return "", err
		}
		result.WriteRune(rune(value))
	}
	return result.String(), nil
}

func TestDirectoryStringUnicode32Oracle(t *testing.T) {
	filename := os.Getenv("BIGFOOT_TEST_COMPOSITE_UNICODE_ORACLE")
	if filename == "" {
		t.Skip("set BIGFOOT_TEST_COMPOSITE_UNICODE_ORACLE for the bounded independent Unicode 3.2 corpus")
	}
	file, err := os.Open(filename)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 65536)
	count := 0
	for scanner.Scan() {
		count++
		parts := strings.Split(scanner.Text(), "\t")
		if len(parts) != 2 {
			t.Fatalf("line %d: malformed oracle", count)
		}
		source, err := pathOracleDecode(parts[0])
		if err != nil {
			t.Fatalf("line %d: %v", count, err)
		}
		actual, accepted := pathPrepareDirectoryString([]byte(source))
		if parts[1] == "!" {
			if accepted {
				t.Errorf("line %d: accepted prohibited input %q", count, source)
			}
			continue
		}
		expected, err := pathOracleDecode(parts[1])
		if err != nil {
			t.Fatalf("line %d: %v", count, err)
		}
		if !accepted || actual != expected {
			t.Errorf("line %d: input %q, got %q (%v), want %q", count, source, actual, accepted, expected)
		}
		if t.Failed() {
			break
		}
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 242763 {
		t.Fatalf("oracle is incomplete: %d cases", count)
	}
	if !t.Failed() {
		fmt.Printf("Unicode 3.2 oracle cases passed: %d\n", count)
	}
}
