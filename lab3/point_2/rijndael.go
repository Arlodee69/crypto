package point2

import (
	"fmt"
	"sync/atomic"

	lab1 "cryptography/lab1/point_2"
	point1 "cryptography/lab3/point_1"
)

var (
	_ lab1.SymmetricCipher  = (*RijndaelCipher)(nil)
	_ lab1.KeyExpander      = keyExpander{}
	_ lab1.RoundTransformer = roundTransformer{}
)

type roundKeys [][]byte

// RijndaelCipher реализует блочный интерфейс первой лабораторной.
// После SetKey один набор раундовых ключей используется для всех блоков.
type RijndaelCipher struct {
	params *parameters
	keys   atomic.Pointer[roundKeys]
}

// NewRijndaelCipher принимает размер блока в байтах (16, 24 или 32)
// и младшие восемь коэффициентов неприводимого модуля степени 8.
func NewRijndaelCipher(blockSize int, modulus byte) (*RijndaelCipher, error) {
	if !supportedSize(blockSize) {
		return nil, fmt.Errorf("размер блока Rijndael должен быть 16, 24 или 32 байта, получено %d", blockSize)
	}
	field, err := (point1.Service{}).NewField(modulus)
	if err != nil {
		return nil, err
	}
	return &RijndaelCipher{params: newParameters(blockSize, field)}, nil
}

func supportedSize(size int) bool {
	return size == 16 || size == 24 || size == 32
}

func (c *RijndaelCipher) SetKey(key []byte) error {
	if c.params == nil {
		return fmt.Errorf("создайте шифр через NewRijndaelCipher")
	}
	expanded, err := (keyExpander{params: c.params}).ExpandKey(key)
	if err != nil {
		return err
	}
	keys := roundKeys(expanded)
	c.keys.Store(&keys)
	return nil
}

func (c *RijndaelCipher) BlockSize() int {
	if c.params == nil {
		return 0
	}
	return c.params.blockSize
}

func (c *RijndaelCipher) EncryptBlock(block []byte) ([]byte, error) {
	return c.transform(block, false)
}

func (c *RijndaelCipher) DecryptBlock(block []byte) ([]byte, error) {
	return c.transform(block, true)
}

func (c *RijndaelCipher) transform(block []byte, inverse bool) ([]byte, error) {
	stored := c.keys.Load()
	if stored == nil {
		return nil, fmt.Errorf("ключ Rijndael не установлен")
	}
	if len(block) != c.BlockSize() {
		return nil, fmt.Errorf("длина блока должна быть %d байт, получено %d", c.BlockSize(), len(block))
	}
	keys := *stored
	first, last, step := 0, len(keys)-1, 1
	if inverse {
		first, last, step = last, first, -1
	}

	state := append([]byte(nil), block...)
	addRoundKey(state, keys[first])
	round := roundTransformer{params: c.params, inverse: inverse}
	for i := first + step; i != last+step; i += step {
		round.final = i == last
		var err error
		state, err = round.Transform(state, keys[i])
		if err != nil {
			return nil, err
		}
	}
	return state, nil
}

type keyExpander struct{ params *parameters }

func (e keyExpander) ExpandKey(key []byte) ([][]byte, error) {
	if !supportedSize(len(key)) {
		return nil, fmt.Errorf("длина ключа Rijndael должна быть 16, 24 или 32 байта, получено %d", len(key))
	}
	nb, nk := e.params.blockSize/4, len(key)/4
	rounds := nb + 6
	if nk > nb {
		rounds = nk + 6
	}
	wordCount := nb * (rounds + 1)
	expanded := make([]byte, 4*wordCount)
	copy(expanded, key)
	sBox := e.params.forwardBox()
	rcon := byte(1)
	field := point1.Service{}
	for i := nk; i < wordCount; i++ {
		previous := expanded[4*(i-1) : 4*i]
		word := [4]byte{previous[0], previous[1], previous[2], previous[3]}
		switch {
		case i%nk == 0:
			word = [4]byte{
				field.Add(sBox[word[1]], rcon), sBox[word[2]], sBox[word[3]], sBox[word[0]],
			}
			rcon = e.params.field.Multiply(rcon, 2)
		case nk == 8 && i%nk == 4:
			for j, v := range word {
				word[j] = sBox[v]
			}
		}
		for j, v := range word {
			expanded[4*i+j] = field.Add(expanded[4*(i-nk)+j], v)
		}
	}

	keys := make([][]byte, rounds+1)
	for i := range keys {
		start, end := i*e.params.blockSize, (i+1)*e.params.blockSize
		keys[i] = expanded[start:end:end]
	}
	return keys, nil
}
