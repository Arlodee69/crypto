package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"

	point1 "cryptography/lab4/point_1"
)

func main() {
	from := flag.Uint("from", 2, "first modulus")
	to := flag.Uint("to", 100000, "last modulus (inclusive)")
	output := flag.String("out", "", "write to this file instead of stdout")
	flag.Parse()
	if *from < 2 || *to < *from || *to > 100000 || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "expected 2 <= from <= to <= 100000")
		os.Exit(2)
	}
	if err := run(uint32(*from), uint32(*to), *output); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(from, to uint32, output string) error {
	if output == "" {
		return writeRoots(os.Stdout, from, to)
	}
	file, err := os.Create(output)
	if err != nil {
		return err
	}
	err = writeRoots(file, from, to)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	return closeErr
}

func writeRoots(output io.Writer, from, to uint32) error {
	writer := bufio.NewWriterSize(output, 64*1024)
	var scratch [12]byte
	for modulus := from; modulus <= to; modulus++ {
		line := strconv.AppendUint(scratch[:0], uint64(modulus), 10)
		if _, err := writer.Write(append(line, ':')); err != nil {
			return err
		}
		var writeErr error
		point1.VisitPrimitiveRoots(modulus, func(root uint32) bool {
			value := strconv.AppendUint(append(scratch[:0], ' '), uint64(root), 10)
			_, writeErr = writer.Write(value)
			return writeErr == nil
		})
		if writeErr != nil {
			return writeErr
		}
		if err := writer.WriteByte('\n'); err != nil {
			return err
		}
	}
	return writer.Flush()
}
