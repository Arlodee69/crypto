package point1

import "testing"

func TestPrimitiveRootsAgainstDefinition(t *testing.T) {
	for modulus := uint32(2); modulus <= 200; modulus++ {
		var units int
		for candidate := uint32(1); candidate < modulus; candidate++ {
			if gcd(candidate, modulus) == 1 {
				units++
			}
		}
		got := make(map[uint32]bool)
		for _, root := range PrimitiveRoots(modulus) {
			if root == 0 || root >= modulus || got[root] {
				t.Fatalf("modulus %d: unexpected or duplicate root %d", modulus, root)
			}
			got[root] = true
		}
		for candidate := uint32(1); candidate < modulus; candidate++ {
			power := candidate
			order := 1
			for power != 1 && order < units {
				power = power * candidate % modulus
				order++
			}
			want := power == 1 && order == units
			if got[candidate] != want {
				t.Fatalf("modulus %d: is %d primitive? got %t, want %t", modulus, candidate, got[candidate], want)
			}
		}
	}
}

func TestVisitStops(t *testing.T) {
	count := 0
	VisitPrimitiveRoots(17, func(root uint32) bool {
		count++
		return false
	})
	if count != 1 {
		t.Fatalf("visited %d roots, want 1", count)
	}
}
