package point1

import (
	"errors"
	"math/big"
	"sort"
)

var ErrInvalidPolynomial = errors.New("полином должен быть положительным целым числом")

// Factor раскладывает двоичный полином над GF(2). Бит i числа задаёт
// коэффициент при xⁱ. Множители возвращаются по возрастанию с повторениями.
// Для единицы результат пуст, а для нуля и отрицательных чисел возвращается ошибка.
func (Service) Factor(polynomial *big.Int) ([]*big.Int, error) {
	if polynomial == nil || polynomial.Sign() <= 0 {
		return nil, ErrInvalidPolynomial
	}
	var factors []*big.Int
	factor(new(big.Int).Set(polynomial), 1, &factors)
	sort.Slice(factors, func(i, j int) bool { return factors[i].Cmp(factors[j]) < 0 })
	return factors, nil
}

func factor(p *big.Int, multiplicity int, factors *[]*big.Int) {
	if p.BitLen() == 1 {
		return
	}
	derivative := new(big.Int)
	for i := 1; i < p.BitLen(); i += 2 {
		derivative.SetBit(derivative, i-1, p.Bit(i))
	}
	if derivative.Sign() == 0 {
		root := new(big.Int)
		for i := 0; i < p.BitLen(); i += 2 {
			root.SetBit(root, i/2, p.Bit(i))
		}
		factor(root, 2*multiplicity, factors)
		return
	}
	common := polynomialGCD(p, derivative)
	if common.BitLen() > 1 {
		quotient := polynomialQuotient(p, common)
		factor(quotient, multiplicity, factors)
		factor(common, multiplicity, factors)
		return
	}
	for _, irreducible := range berlekamp(p) {
		for i := 0; i < multiplicity; i++ {
			*factors = append(*factors, new(big.Int).Set(irreducible))
		}
	}
}

func polynomialQuotient(dividend, divisor *big.Int) *big.Int {
	quotient := new(big.Int)
	remainder := new(big.Int).Set(dividend)
	reduce(remainder, divisor, quotient)
	return quotient
}

func reduce(remainder, divisor, quotient *big.Int) {
	var shifted big.Int
	for remainder.BitLen() >= divisor.BitLen() {
		shift := remainder.BitLen() - divisor.BitLen()
		if quotient != nil {
			quotient.SetBit(quotient, shift, 1)
		}
		remainder.Xor(remainder, shifted.Lsh(divisor, uint(shift)))
	}
}

func polynomialGCD(a, b *big.Int) *big.Int {
	left, right := new(big.Int).Set(a), new(big.Int).Set(b)
	for right.Sign() != 0 {
		reduce(left, right, nil)
		left, right = right, left
	}
	return left
}

// berlekamp раскладывает полином без кратных множителей. Для каждого элемента
// ядра Q-I остаток по любому неприводимому множителю равен 0 или 1.
func berlekamp(p *big.Int) []*big.Int {
	basis := berlekampBasis(p)
	factors := []*big.Int{p}
	for _, splitter := range basis {
		if len(factors) == len(basis) {
			break
		}
		if splitter.BitLen() < 2 {
			continue
		}
		count := len(factors)
		for i := 0; i < count; i++ {
			current := factors[i]
			common := polynomialGCD(current, splitter)
			if common.BitLen() > 1 && common.BitLen() < current.BitLen() {
				quotient := polynomialQuotient(current, common)
				factors[i] = common
				factors = append(factors, quotient)
			}
		}
	}
	return factors
}

func berlekampBasis(p *big.Int) []*big.Int {
	degree := p.BitLen() - 1
	rows := make([]big.Int, degree)
	power := big.NewInt(1)
	for col := 0; col < degree; col++ {
		// Столбец j матрицы Q — коэффициенты x^(2j) mod p.
		for row := 0; row < power.BitLen(); row++ {
			rows[row].SetBit(&rows[row], col, power.Bit(row))
		}
		rows[col].SetBit(&rows[col], col, rows[col].Bit(col)^1)
		power.Lsh(power, 2)
		reduce(power, p, nil)
	}

	var pivots, free []int
	for col := 0; col < degree; col++ {
		rank := len(pivots)
		pivot := rank
		for pivot < degree && rows[pivot].Bit(col) == 0 {
			pivot++
		}
		if pivot == degree {
			free = append(free, col)
			continue
		}
		rows[rank], rows[pivot] = rows[pivot], rows[rank]
		for row := range rows {
			if row != rank && rows[row].Bit(col) != 0 {
				rows[row].Xor(&rows[row], &rows[rank])
			}
		}
		pivots = append(pivots, col)
	}

	basis := make([]*big.Int, 0, len(free))
	for _, col := range free {
		vector := new(big.Int)
		vector.SetBit(vector, col, 1)
		for row, pivot := range pivots {
			vector.SetBit(vector, pivot, rows[row].Bit(col))
		}
		basis = append(basis, vector)
	}
	return basis
}
