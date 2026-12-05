package point2

import (
	"math/big"
	"testing"
)

func TestSharedKeys(t *testing.T) {
	alice, err := NewParticipant()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := NewParticipant()
	if err != nil {
		t.Fatal(err)
	}
	alicePublic, bobPublic := alice.Public(), bob.Public()
	aliceKeys, err := alice.SharedKeys(bobPublic[:])
	if err != nil {
		t.Fatal(err)
	}
	bobKeys, err := bob.SharedKeys(alicePublic[:])
	if err != nil {
		t.Fatal(err)
	}
	if aliceKeys != bobKeys {
		t.Fatal("participants derived different keys")
	}
}

func TestRejectInvalidPublicValues(t *testing.T) {
	participant, err := NewParticipant()
	if err != nil {
		t.Fatal(err)
	}
	modulus, _ := new(big.Int).SetString(modulusHex, 16)
	for _, value := range []*big.Int{
		big.NewInt(0), big.NewInt(1),
		new(big.Int).Sub(modulus, big.NewInt(2)),
		new(big.Int).Sub(modulus, big.NewInt(1)), modulus,
	} {
		encoded := value.FillBytes(make([]byte, PublicSize))
		if _, err := participant.SharedKeys(encoded); err == nil {
			t.Fatalf("accepted invalid public value %x", value)
		}
	}
	if _, err := participant.SharedKeys([]byte{2}); err == nil {
		t.Fatal("accepted a truncated public value")
	}
}
