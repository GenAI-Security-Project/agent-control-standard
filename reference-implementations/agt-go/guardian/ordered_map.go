package guardian

import (
	"iter"
	"maps"
	"slices"
)

// orderedMap is a map that remembers the order its keys were set in. The
// zero value is an empty map.
type orderedMap[K comparable, V any] struct {
	values map[K]V
	keys   []K
}

func (m orderedMap[K, V]) get(key K) (V, bool) {
	value, ok := m.values[key]
	return value, ok
}

// all yields every entry, oldest first.
func (m orderedMap[K, V]) all() iter.Seq2[K, V] {
	return func(yield func(K, V) bool) {
		for _, key := range m.keys {
			if !yield(key, m.values[key]) {
				return
			}
		}
	}
}

func (m orderedMap[K, V]) clone() orderedMap[K, V] {
	return orderedMap[K, V]{values: maps.Clone(m.values), keys: slices.Clone(m.keys)}
}

// set stores value under key as the newest entry, replacing an entry that
// has this key.
func (m *orderedMap[K, V]) set(key K, value V) {
	m.delete(key)
	if m.values == nil {
		m.values = map[K]V{}
	}
	m.values[key] = value
	m.keys = append(m.keys, key)
}

// delete removes every entry with one of these keys, in one pass over the
// order whatever the number of keys. A key that is not set is ignored.
func (m *orderedMap[K, V]) delete(keys ...K) {
	before := len(m.values)
	for _, key := range keys {
		delete(m.values, key)
	}
	if len(m.values) == before {
		return
	}
	m.keys = slices.DeleteFunc(m.keys, func(k K) bool {
		_, kept := m.values[k]
		return !kept
	})
}
