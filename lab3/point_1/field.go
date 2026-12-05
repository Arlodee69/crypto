package point1

import (
	"errors"
	"fmt"
	"math/bits"
)

// AESModulus кодирует x⁸ + x⁴ + x³ + x + 1. Старший член x⁸ подразумевается.
const AESModulus byte = 0x1b

var (
	ErrReducibleModulus = errors.New("приводимый модуль GF(2^8)")
	ErrZeroInverse      = errors.New("у нуля нет обратного элемента")
)

// Service выполняет операции над двоичными полиномами без хранения состояния.
type Service struct{}

func (Service) Add(a, b byte) byte { return a ^ b }

// IsIrreducible проверяет над GF(2) полином x⁸ + lower, где lower кодирует
// коэффициенты при x⁰ … x⁷.
func (Service) IsIrreducible(lower byte) bool {
	if lower&1 == 0 {
		return false
	}
	modulus := uint16(lower) | 0x100
	const x uint16 = 2
	power := x
	for i := 1; i <= 8; i++ {
		var square uint16
		for bit := 0; bit < 8; bit++ {
			square |= (power >> bit & 1) << (2 * bit)
		}
		power = byteRemainder(square, modulus)
		// В тесте Рабина для степени 8 единственный простой делитель 8 — 2.
		if i == 4 && byteGCD(power^x, modulus) != 1 {
			return false
		}
	}
	return power == x
}

func (s Service) IrreduciblePolynomials() []byte {
	moduli := make([]byte, 0, 30)
	for lower := 1; lower < 256; lower += 2 {
		if s.IsIrreducible(byte(lower)) {
			moduli = append(moduli, byte(lower))
		}
	}
	return moduli
}

func byteRemainder(dividend, divisor uint16) uint16 {
	divisorBits := bits.Len16(divisor)
	for shift := bits.Len16(dividend) - divisorBits; shift >= 0; shift = bits.Len16(dividend) - divisorBits {
		dividend ^= divisor << shift
	}
	return dividend
}

func byteGCD(a, b uint16) uint16 {
	for b != 0 {
		a, b = b, byteRemainder(a, b)
	}
	return a
}

// Field хранит проверенный модуль, чтобы выполнять операции без повторной
// проверки неприводимости. Нулевое значение Field использует модуль AES.
type Field struct{ modulus byte }

func (s Service) NewField(modulus byte) (Field, error) {
	if !s.IsIrreducible(modulus) {
		return Field{}, fmt.Errorf("%w: 0x%03X", ErrReducibleModulus, uint16(modulus)|0x100)
	}
	return Field{modulus: modulus}, nil
}

func (s Service) Multiply(a, b, modulus byte) (byte, error) {
	field, err := s.NewField(modulus)
	if err != nil {
		return 0, err
	}
	return field.Multiply(a, b), nil
}

func (s Service) Inverse(a, modulus byte) (byte, error) {
	field, err := s.NewField(modulus)
	if err != nil {
		return 0, err
	}
	return field.Inverse(a)
}

func (f Field) Multiply(a, b byte) byte {
	modulus := f.modulus
	if modulus == 0 {
		modulus = AESModulus
	}
	var result byte
	for b != 0 {
		if b&1 != 0 {
			result ^= a
		}
		high := a&0x80 != 0
		a <<= 1
		if high {
			a ^= modulus
		}
		b >>= 1
	}
	return result
}

func (f Field) Inverse(a byte) (byte, error) {
	if a == 0 {
		return 0, ErrZeroInverse
	}
	// В мультипликативной группе порядка 255 обратный элемент равен a²⁵⁴.
	result := byte(1)
	for exponent := 254; exponent > 0; exponent >>= 1 {
		if exponent&1 != 0 {
			result = f.Multiply(result, a)
		}
		a = f.Multiply(a, a)
	}
	return result, nil
}
