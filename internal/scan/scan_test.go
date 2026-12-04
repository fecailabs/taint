package scan

import "testing"

func TestWidthDetectsIndent(t *testing.T) {
	if got := width("{\n       \"a\": 1\n}"); got != 7 {
		t.Fatalf("want 7, got %d", got)
	}
	if got := width("{\n  \"a\": 1\n}"); got != 2 {
		t.Fatalf("want 2, got %d", got)
	}
}

func TestWidthCompactIsZero(t *testing.T) {
	if got := width("{\"a\":1}"); got != 0 {
		t.Fatalf("want 0 for compact JSON, got %d", got)
	}
}

func TestWidthClosingBrace(t *testing.T) {
	if got := width("{\n          }"); got != 10 {
		t.Fatalf("want 10 for an indented closing brace, got %d", got)
	}
}

func TestMergeProto(t *testing.T) {
	out, ok := mergeProto(`{"name":"bob","role":"user"}`, `{"__proto__":{"status":510}}`)
	if !ok {
		t.Fatal("expected merge to succeed")
	}
	if !contains(out, `"name":"bob"`) || !contains(out, `"__proto__"`) || !contains(out, `"role":"user"`) {
		t.Fatalf("merge lost template or payload: %s", out)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestJoin(t *testing.T) {
	if join("https://h/a", "x=1") != "https://h/a?x=1" {
		t.Fatal("expected ? separator")
	}
	if join("https://h/a?y=2", "x=1") != "https://h/a?y=2&x=1" {
		t.Fatal("expected & separator")
	}
}
