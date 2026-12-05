package point2

import (
	"crypto/rand"
	"fmt"
	"math/big"

	arithmetic "cryptography/lab2/point_1"
)

const modulusHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
	"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
	"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
	"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
	"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
	"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
	"83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
	"670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF"

const PublicSize = 256

type Participant struct {
	private *big.Int
	public  [PublicSize]byte
}

type Keys struct {
	DES      [8]byte
	Rijndael [16]byte
}

func NewParticipant() (*Participant, error) {
	modulus, _ := new(big.Int).SetString(modulusHex, 16)
	var random [41]byte
	if _, err := rand.Read(random[:]); err != nil {
		return nil, fmt.Errorf("generate private exponent: %w", err)
	}
	random[0] |= 0x80
	participant := &Participant{private: new(big.Int).SetBytes(random[:])}
	public, err := (arithmetic.Service{}).ModPow(big.NewInt(2), participant.private, modulus)
	if err != nil {
		return nil, err
	}
	public.FillBytes(participant.public[:])
	return participant, nil
}

func (participant *Participant) Public() [PublicSize]byte {
	return participant.public
}

func (participant *Participant) SharedKeys(peerPublic []byte) (Keys, error) {
	var keys Keys
	if participant == nil || participant.private == nil {
		return keys, fmt.Errorf("participant has no private exponent")
	}
	if len(peerPublic) != PublicSize {
		return keys, fmt.Errorf("expected a %d-byte public value", PublicSize)
	}
	modulus, _ := new(big.Int).SetString(modulusHex, 16)
	one := big.NewInt(1)
	upper := new(big.Int).Sub(modulus, one)
	peer := new(big.Int).SetBytes(peerPublic)
	if peer.Cmp(one) <= 0 || peer.Cmp(upper) >= 0 {
		return keys, fmt.Errorf("peer public value is out of range")
	}
	service := arithmetic.Service{}
	order := new(big.Int).Rsh(upper, 1)
	check, err := service.ModPow(peer, order, modulus)
	if err != nil {
		return keys, err
	}
	if check.Cmp(one) != 0 {
		return keys, fmt.Errorf("peer public value is not in the subgroup")
	}
	shared, err := service.ModPow(peer, participant.private, modulus)
	if err != nil {
		return keys, err
	}
	var secret [PublicSize]byte
	shared.FillBytes(secret[:])
	copy(keys.DES[:], secret[PublicSize-24:PublicSize-16])
	copy(keys.Rijndael[:], secret[PublicSize-16:])
	return keys, nil
}
