package point2

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"testing"

	point1 "cryptography/lab3/point_1"
)

func TestRijndaelVectors(t *testing.T) {
	// Daemen, Rijmen, The Design of Rijndael, приложение D.3.
	// https://cs.ru.nl/~joan/papers/JDA_VRI_Rijndael_2002.pdf#page=233
	vectors := []struct {
		block, key int
		ciphertext string
	}{
		{16, 16, "66e94bd4ef8a2c3b884cfa59ca342b2e"},
		{16, 24, "aae06992acbf52a3e8f4a96ec9300bd7"},
		{16, 32, "dc95c078a2408989ad48a21492842087"},
		{24, 16, "a92732eb488d8bb98ecd8d95dc9c02e052f250ad369b3849"},
		{24, 24, "c6348be20007bac4a8bd62890c8147a2432e760e9a9f9ab8"},
		{24, 32, "17004e806faef168fc9cd56f98f070982075c70c8132b945"},
		{32, 24, "f927363ef5b3b4984a9eb9109844152ec167f08102644e3f9028070433df9f2a"},
		{32, 32, "c6227e7740b7e53b5cb77865278eab0726f62366d9aabad908936123a1fc8af3"},
	}
	for _, v := range vectors {
		t.Run(fmt.Sprintf("%d-%d", v.block*8, v.key*8), func(t *testing.T) {
			checkVector(t, make([]byte, v.key), make([]byte, v.block), v.ciphertext)
		})
	}

	// Вектор Брайана Глэдмана для блока 256 бит и ключа 128 бит.
	// https://github.com/bcgit/bc-java/blob/main/core/src/test/java/org/bouncycastle/crypto/test/RijndaelTest.java#L82-L84
	t.Run("256-128", func(t *testing.T) {
		key, err := hex.DecodeString("2b7e151628aed2a6abf7158809cf4f3c")
		if err != nil {
			t.Fatal(err)
		}
		block, err := hex.DecodeString("3243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c8")
		if err != nil {
			t.Fatal(err)
		}
		checkVector(t, key, block, "7d15479076b69a46ffb3b3beae97ad8313f622f67fedb487de9f06b9ed9c8f19")
	})
}

func checkVector(t *testing.T, key, plaintext []byte, ciphertext string) {
	t.Helper()
	cipher, err := NewRijndaelCipher(len(plaintext), point1.AESModulus)
	if err != nil {
		t.Fatal(err)
	}
	if err := cipher.SetKey(key); err != nil {
		t.Fatal(err)
	}
	original := append([]byte(nil), plaintext...)
	got, err := cipher.EncryptBlock(plaintext)
	if err != nil || hex.EncodeToString(got) != ciphertext {
		t.Fatalf("шифрование: %x, ожидалось %s, ошибка %v", got, ciphertext, err)
	}
	restored, err := cipher.DecryptBlock(got)
	if err != nil || !bytes.Equal(restored, original) {
		t.Fatalf("дешифрование: %x, %v", restored, err)
	}
	if hex.EncodeToString(got) != ciphertext || !bytes.Equal(plaintext, original) {
		t.Fatal("входной блок изменился")
	}
}

func TestRijndaelModulus(t *testing.T) {
	if _, err := NewRijndaelCipher(16, 0x01); !errors.Is(err, point1.ErrReducibleModulus) {
		t.Fatalf("приводимый модуль: %v", err)
	}
	plaintext := []byte("0123456789ABCDEF")
	key := []byte("0123456789abcdef")
	seen := make(map[string]byte)
	for _, modulus := range (point1.Service{}).IrreduciblePolynomials() {
		cipher, err := NewRijndaelCipher(16, modulus)
		if err != nil {
			t.Fatal(err)
		}
		if err := cipher.SetKey(key); err != nil {
			t.Fatal(err)
		}
		encrypted, err := cipher.EncryptBlock(plaintext)
		if err != nil {
			t.Fatal(err)
		}
		restored, err := cipher.DecryptBlock(encrypted)
		if err != nil || !bytes.Equal(restored, plaintext) {
			t.Fatalf("модуль %02X: %x, %v", modulus, restored, err)
		}
		if previous, ok := seen[string(encrypted)]; ok {
			t.Fatalf("модули %02X и %02X дали одинаковый шифротекст", previous, modulus)
		}
		seen[string(encrypted)] = modulus
	}
}
