package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/signal"
	"path/filepath"

	point5 "cryptography/lab1/point_5"
	point1 "cryptography/lab3/point_1"
	point2 "cryptography/lab3/point_2"
)

func main() {
	output := flag.String("out", "demo_output", "каталог результатов")
	verbose := flag.Bool("v", false, "выводить результаты каждого режима и набивки")
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	err := run(ctx, *output, flag.Args(), *verbose)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, output string, files []string, verbose bool) error {
	if err := demonstrateField(); err != nil {
		return err
	}
	if err := os.MkdirAll(output, 0755); err != nil {
		return err
	}
	// Пропускается go test ./... даже при наличии демонстрационных файлов .go.
	root, err := os.MkdirTemp(output, "_rijndael-")
	if err != nil {
		return err
	}
	fmt.Println("Каталог результатов", root)

	log := io.Discard
	if verbose {
		log = os.Stdout
	}
	sizes := [3]int{16, 24, 32}
	for _, modulus := range []byte{point1.AESModulus, 0x1d} {
		for _, blockSize := range sizes {
			for _, keySize := range sizes {
				cipher, err := point2.NewRijndaelCipher(blockSize, modulus)
				if err != nil {
					return err
				}
				key := make([]byte, keySize)
				for i := range key {
					key[i] = byte(i)
				}
				name := fmt.Sprintf("m%03X-b%d-k%d", 0x100|int(modulus), blockSize*8, keySize*8)
				if err := point5.TestBytes(ctx, cipher, key, log); err != nil {
					return fmt.Errorf("%s, массивы: %w", name, err)
				}
				dir := filepath.Join(root, name)
				if err := point5.TestFiles(ctx, cipher, key, dir, files, log); err != nil {
					return fmt.Errorf("%s, файлы: %w", name, err)
				}
				fmt.Printf("%s — массивы и файлы восстановлены\n", name)
			}
		}
	}
	return nil
}

func demonstrateField() error {
	service := point1.Service{}
	moduli := service.IrreduciblePolynomials()
	if len(moduli) != 30 {
		return fmt.Errorf("ожидалось 30 неприводимых модулей, получено %d", len(moduli))
	}
	fmt.Printf("Неприводимые модули степени 8 (%d), младшие байты: % X\n", len(moduli), moduli)
	product, err := service.Multiply(0x57, 0x83, point1.AESModulus)
	if err != nil {
		return err
	}
	inverse, err := service.Inverse(0x53, point1.AESModulus)
	if err != nil {
		return err
	}
	fmt.Printf("GF(2^8), модуль 0x11B: 57 + 83 = %02X, 57 × 83 = %02X, 53⁻¹ = %02X\n",
		service.Add(0x57, 0x83), product, inverse)

	factors, err := service.Factor(big.NewInt(0x1b))
	if err != nil {
		return err
	}
	fmt.Printf("Множители полинома 0x1B над GF(2): %02X\n", factors)

	// x⁸ + 1 = (x + 1)⁸.
	_, multiplyErr := service.Multiply(0x57, 0x83, 0x01)
	if !errors.Is(multiplyErr, point1.ErrReducibleModulus) {
		return fmt.Errorf("умножение с модулем 0x101: ожидалась ошибка приводимости, получено %v", multiplyErr)
	}
	fmt.Println("Умножение:", multiplyErr)
	_, inverseErr := service.Inverse(0x53, 0x01)
	if !errors.Is(inverseErr, point1.ErrReducibleModulus) {
		return fmt.Errorf("обращение с модулем 0x101: ожидалась ошибка приводимости, получено %v", inverseErr)
	}
	fmt.Println("Обращение:", inverseErr)
	return nil
}
