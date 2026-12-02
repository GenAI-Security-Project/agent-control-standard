package guardian

import (
	"slices"
	"testing"
)

func keysOf[K comparable, V any](m orderedMap[K, V]) []K {
	var keys []K
	for k := range m.all() {
		keys = append(keys, k)
	}
	return keys
}

func TestOrderedMapSetMovesAKeyToTheEnd(t *testing.T) {
	var m orderedMap[string, int]
	m.set("a", 1)
	m.set("b", 2)
	m.set("a", 3)
	if got := keysOf(m); !slices.Equal(got, []string{"b", "a"}) {
		t.Fatalf("order %v", got)
	}
	if v, _ := m.get("a"); v != 3 {
		t.Fatalf("value %d", v)
	}
}
