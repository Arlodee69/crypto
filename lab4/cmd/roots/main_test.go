package main

import (
	"strings"
	"testing"
)

func TestWriteRoots(t *testing.T) {
	var output strings.Builder
	if err := writeRoots(&output, 2, 8); err != nil {
		t.Fatal(err)
	}
	const expected = "2: 1\n3: 2\n4: 3\n5: 2 3\n6: 5\n7: 3 5\n8:\n"
	if output.String() != expected {
		t.Fatalf("got %q, want %q", output.String(), expected)
	}
}
