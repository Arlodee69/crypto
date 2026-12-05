package point1

import (
	"errors"
	"math/big"
	"testing"
)

func TestByteField(t *testing.T) {
	service := Service{}
	if got := service.Add(0x57, 0x83); got != 0xd4 {
		t.Fatalf("сложение: %02X", got)
	}
	if got, err := service.Multiply(0x57, 0x83, AESModulus); got != 0xc1 || err != nil {
		t.Fatalf("умножение: %02X, %v", got, err)
	}
	if got, err := service.Inverse(0x53, AESModulus); got != 0xca || err != nil {
		t.Fatalf("обращение: %02X, %v", got, err)
	}
	if _, err := service.Multiply(2, 3, 0x01); !errors.Is(err, ErrReducibleModulus) {
		t.Fatalf("умножение по приводимому модулю: %v", err)
	}
	if _, err := service.Inverse(2, 0x01); !errors.Is(err, ErrReducibleModulus) {
		t.Fatalf("обращение по приводимому модулю: %v", err)
	}
	if _, err := service.Inverse(0, AESModulus); !errors.Is(err, ErrZeroInverse) {
		t.Fatalf("обращение нуля: %v", err)
	}

	moduli := service.IrreduciblePolynomials()
	if len(moduli) != 30 {
		t.Fatalf("получено %d неприводимых модулей", len(moduli))
	}
	for _, modulus := range moduli {
		field, err := service.NewField(modulus)
		if err != nil {
			t.Fatal(err)
		}
		for x := 1; x < 256; x++ {
			inverse, err := field.Inverse(byte(x))
			if err != nil || field.Multiply(byte(x), inverse) != 1 {
				t.Fatalf("0x1%02X, x = %02X: неверный обратный элемент %02X, %v", modulus, x, inverse, err)
			}
		}
	}
}

func TestFactor(t *testing.T) {
	service := Service{}
	// x⁷⁰ · (x+1)² · (x⁸+x⁴+x³+x+1) · (x⁸+x⁴+x³+x²+1).
	want := make([]int64, 70)
	for i := range want {
		want[i] = 2
	}
	want = append(want, 3, 3, 0x11b, 0x11d)
	p := big.NewInt(1)
	for _, f := range want {
		var product, shifted big.Int
		for bit := 0; f>>bit != 0; bit++ {
			if f>>bit&1 != 0 {
				product.Xor(&product, shifted.Lsh(p, uint(bit)))
			}
		}
		p.Set(&product)
	}
	original := new(big.Int).Set(p)
	got, err := service.Factor(p)
	if err != nil || len(got) != len(want) {
		t.Fatalf("факторизация %X: %v, %v", p, got, err)
	}
	for i, f := range got {
		if f.Cmp(big.NewInt(want[i])) != 0 {
			t.Fatalf("множитель %d равен %X, ожидался %X", i, f, want[i])
		}
	}
	if p.Cmp(original) != 0 {
		t.Fatalf("исходный полином изменился: %X → %X", original, p)
	}
	if factors, err := service.Factor(big.NewInt(1)); len(factors) != 0 || err != nil {
		t.Fatalf("единица: %v, %v", factors, err)
	}
	for _, p := range []*big.Int{nil, big.NewInt(0), big.NewInt(-1)} {
		if _, err := service.Factor(p); !errors.Is(err, ErrInvalidPolynomial) {
			t.Fatalf("полином %v: %v", p, err)
		}
	}
}
