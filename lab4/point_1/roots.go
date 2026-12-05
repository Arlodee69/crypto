package point1

func PrimitiveRoots(modulus uint32) []uint32 {
	var roots []uint32
	VisitPrimitiveRoots(modulus, func(root uint32) bool {
		roots = append(roots, root)
		return true
	})
	return roots
}

func VisitPrimitiveRoots(modulus uint32, visit func(uint32) bool) {
	if modulus < 2 {
		return
	}
	if modulus == 2 {
		visit(1)
		return
	}
	if modulus == 4 {
		visit(3)
		return
	}
	if modulus%4 == 0 {
		return
	}
	oddPart := modulus
	if oddPart%2 == 0 {
		oddPart /= 2
	}
	factors := primeFactors(oddPart)
	if len(factors) != 1 {
		return
	}
	order := oddPart - oddPart/factors[0]
	orderFactors := primeFactors(order)
	for candidate := uint32(2); candidate < modulus; candidate++ {
		if gcd(candidate, modulus) != 1 {
			continue
		}
		generator := true
		for _, prime := range orderFactors {
			if modPow(candidate, order/prime, modulus) == 1 {
				generator = false
				break
			}
		}
		if !generator {
			continue
		}
		power := uint32(1)
		for exponent := uint32(1); exponent < order; exponent++ {
			power = mulMod(power, candidate, modulus)
			if coprimeToFactors(exponent, orderFactors) && !visit(power) {
				return
			}
		}
		return
	}
}

func coprimeToFactors(value uint32, factors []uint32) bool {
	for _, factor := range factors {
		if value%factor == 0 {
			return false
		}
	}
	return true
}

func primeFactors(value uint32) []uint32 {
	var factors []uint32
	for divisor := uint32(2); divisor <= value/divisor; divisor++ {
		if value%divisor == 0 {
			factors = append(factors, divisor)
			for value%divisor == 0 {
				value /= divisor
			}
		}
	}
	if value > 1 {
		factors = append(factors, value)
	}
	return factors
}

func gcd(left, right uint32) uint32 {
	for right != 0 {
		left, right = right, left%right
	}
	return left
}

func mulMod(left, right, modulus uint32) uint32 {
	return uint32(uint64(left) * uint64(right) % uint64(modulus))
}

func modPow(base, exponent, modulus uint32) uint32 {
	result := uint32(1)
	for ; exponent != 0; exponent >>= 1 {
		if exponent&1 != 0 {
			result = mulMod(result, base, modulus)
		}
		base = mulMod(base, base, modulus)
	}
	return result
}
