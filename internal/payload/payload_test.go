package payload

import (
	"strings"
	"testing"
)

func TestReflectBodies(t *testing.T) {
	bodies := ReflectBodies("prop", "val")
	if len(bodies) != 2 {
		t.Fatalf("expected 2 bodies, got %d", len(bodies))
	}
	if !strings.Contains(bodies[0], "__proto__") || !strings.Contains(bodies[0], "\"prop\":\"val\"") {
		t.Fatalf("unexpected body: %s", bodies[0])
	}
	if !strings.Contains(bodies[1], "constructor") || !strings.Contains(bodies[1], "prototype") {
		t.Fatalf("unexpected constructor body: %s", bodies[1])
	}
}

func TestStatusBodies(t *testing.T) {
	bodies := StatusBodies(510)
	if !strings.Contains(bodies[0], "\"status\":510") {
		t.Fatalf("unexpected status body: %s", bodies[0])
	}
}

func TestQueryVectors(t *testing.T) {
	vectors := QueryVectors("x", "1")
	if len(vectors) != 3 {
		t.Fatalf("expected 3 vectors, got %d", len(vectors))
	}
	if vectors[0] != "__proto__[x]=1" {
		t.Fatalf("unexpected vector: %s", vectors[0])
	}
}

func TestCanaryUnique(t *testing.T) {
	if Canary() == Canary() {
		t.Fatal("canaries should be unique")
	}
}
