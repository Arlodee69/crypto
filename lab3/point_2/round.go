package point2

import (
	"fmt"
	"math/bits"
	"sync"

	point1 "cryptography/lab3/point_1"
)

type parameters struct {
	blockSize  int
	field      point1.Field
	shifts     [4]int
	mix        [4][256]byte
	inverseMix [4][256]byte

	forwardOnce sync.Once
	inverseOnce sync.Once
	sBox        [256]byte
	inverseSBox [256]byte
}

func newParameters(blockSize int, field point1.Field) *parameters {
	p := &parameters{blockSize: blockSize, field: field, shifts: [4]int{0, 1, 2, 3}}
	if blockSize == 32 {
		p.shifts = [4]int{0, 1, 3, 4}
	}
	for i, coefficient := range [4]byte{2, 3, 1, 1} {
		for x := range p.mix[i] {
			p.mix[i][x] = field.Multiply(coefficient, byte(x))
		}
	}
	for i, coefficient := range [4]byte{14, 11, 13, 9} {
		for x := range p.inverseMix[i] {
			p.inverseMix[i][x] = field.Multiply(coefficient, byte(x))
		}
	}
	return p
}

func (p *parameters) forwardBox() *[256]byte {
	p.forwardOnce.Do(func() {
		for i := range p.sBox {
			x := p.inverseOrZero(byte(i))
			p.sBox[i] = x ^ bits.RotateLeft8(x, 1) ^ bits.RotateLeft8(x, 2) ^
				bits.RotateLeft8(x, 3) ^ bits.RotateLeft8(x, 4) ^ 0x63
		}
	})
	return &p.sBox
}

func (p *parameters) backwardBox() *[256]byte {
	p.inverseOnce.Do(func() {
		for i := range p.inverseSBox {
			x := byte(i)
			// Сначала обратное аффинное преобразование, затем обращение в поле.
			x = bits.RotateLeft8(x, 1) ^ bits.RotateLeft8(x, 3) ^ bits.RotateLeft8(x, 6) ^ 0x05
			p.inverseSBox[i] = p.inverseOrZero(x)
		}
	})
	return &p.inverseSBox
}

func (p *parameters) inverseOrZero(x byte) byte {
	if x == 0 {
		return 0
	}
	inverse, _ := p.field.Inverse(x) // Для ненулевого элемента поля обратный всегда существует.
	return inverse
}

type roundTransformer struct {
	params  *parameters
	inverse bool
	final   bool
}

// Transform меняет рабочую копию блока. RijndaelCipher копирует вход до начала раундов.
func (r roundTransformer) Transform(state, roundKey []byte) ([]byte, error) {
	if len(state) != r.params.blockSize || len(roundKey) != r.params.blockSize {
		return nil, fmt.Errorf("раунд Rijndael требует блок и ключ по %d байт", r.params.blockSize)
	}
	if r.inverse {
		r.shiftRows(state)
		substitute(state, r.params.backwardBox())
		addRoundKey(state, roundKey)
		if !r.final {
			mixColumns(state, &r.params.inverseMix)
		}
	} else {
		substitute(state, r.params.forwardBox())
		r.shiftRows(state)
		if !r.final {
			mixColumns(state, &r.params.mix)
		}
		addRoundKey(state, roundKey)
	}
	return state, nil
}

func addRoundKey(state, key []byte) {
	field := point1.Service{}
	for i := range state {
		state[i] = field.Add(state[i], key[i])
	}
}

func substitute(state []byte, box *[256]byte) {
	for i, x := range state {
		state[i] = box[x]
	}
}

func (r roundTransformer) shiftRows(state []byte) {
	// Каждый столбец состояния занимает четыре последовательных байта.
	var original [32]byte
	copy(original[:], state)
	columns := len(state) / 4
	for row := 1; row < 4; row++ {
		shift := r.params.shifts[row]
		if r.inverse {
			shift = columns - shift
		}
		source := 4*shift + row
		for destination := row; destination < len(state); destination += 4 {
			state[destination] = original[source]
			source += 4
			if source >= len(state) {
				source = row
			}
		}
	}
}

func mixColumns(state []byte, products *[4][256]byte) {
	field := point1.Service{}
	a, b, c, d := &products[0], &products[1], &products[2], &products[3]
	for i := 0; i < len(state); i += 4 {
		x0, x1, x2, x3 := state[i], state[i+1], state[i+2], state[i+3]
		state[i] = field.Add(field.Add(a[x0], b[x1]), field.Add(c[x2], d[x3]))
		state[i+1] = field.Add(field.Add(d[x0], a[x1]), field.Add(b[x2], c[x3]))
		state[i+2] = field.Add(field.Add(c[x0], d[x1]), field.Add(a[x2], b[x3]))
		state[i+3] = field.Add(field.Add(b[x0], c[x1]), field.Add(d[x2], a[x3]))
	}
}
