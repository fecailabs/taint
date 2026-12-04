package scan

import "testing"

func TestIndented(t *testing.T) {
	if !indented("{\n          \"a\": 1\n}") {
		t.Fatal("expected indented to detect ten-space indentation")
	}
	if indented("{\"a\":1}") {
		t.Fatal("compact JSON should not be reported as indented")
	}
}

func TestLooksJSON(t *testing.T) {
	if !looksJSON("  {\"a\":1}") {
		t.Fatal("expected object to look like JSON")
	}
	if !looksJSON("[1,2]") {
		t.Fatal("expected array to look like JSON")
	}
	if looksJSON("<html></html>") {
		t.Fatal("HTML should not look like JSON")
	}
}
