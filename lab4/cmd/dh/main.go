package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	cipherapi "cryptography/lab1/point_2"
	des "cryptography/lab1/point_4"
	field "cryptography/lab3/point_1"
	rijndael "cryptography/lab3/point_2"
	dh "cryptography/lab4/point_2"
)

type blocks struct {
	DES      []byte `json:"des"`
	Rijndael []byte `json:"rijndael"`
}

type messages struct {
	DES      string
	Rijndael string
}

var (
	request  = messages{DES: "AliceDES", Rijndael: "Alice to Bob: OK"}
	response = messages{DES: "Bob--DES", Rijndael: "Bob to Alice: OK"}
)

func main() {
	var err error
	switch {
	case len(os.Args) == 1:
		err = runDemo()
	case len(os.Args) == 2 && os.Args[1] == "worker":
		err = runPeer(os.Stdin, os.Stdout, false)
	default:
		err = fmt.Errorf("usage: dh")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runDemo() (err error) {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, executable, "worker")
	child.Stderr = os.Stderr
	input, err := child.StdinPipe()
	if err != nil {
		return err
	}
	output, err := child.StdoutPipe()
	if err != nil {
		input.Close()
		return err
	}
	if err := child.Start(); err != nil {
		input.Close()
		output.Close()
		return err
	}
	defer func() {
		input.Close()
		if err != nil {
			child.Process.Kill()
		}
		if waitErr := child.Wait(); err == nil {
			err = waitErr
		}
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		if err == nil {
			fmt.Printf("Alice PID %d, Bob PID %d: DES and Rijndael round trips verified\n", os.Getpid(), child.Process.Pid)
		}
	}()
	return runPeer(output, input, true)
}

func runPeer(input io.Reader, output io.Writer, initiator bool) error {
	participant, err := dh.NewParticipant()
	if err != nil {
		return err
	}
	decoder := json.NewDecoder(input)
	encoder := json.NewEncoder(output)
	public := participant.Public()
	if err := encoder.Encode(public[:]); err != nil {
		return fmt.Errorf("send public value: %w", err)
	}
	var peerPublic []byte
	if err := decoder.Decode(&peerPublic); err != nil {
		return fmt.Errorf("read public value: %w", err)
	}
	keys, err := participant.SharedKeys(peerPublic)
	if err != nil {
		return err
	}
	desCipher := des.NewDESCipher()
	if err := desCipher.SetKey(keys.DES[:]); err != nil {
		return err
	}
	rijndaelCipher, err := rijndael.NewRijndaelCipher(len(keys.Rijndael), field.AESModulus)
	if err != nil {
		return err
	}
	if err := rijndaelCipher.SetKey(keys.Rijndael[:]); err != nil {
		return err
	}

	send := func(plain messages) error {
		desBlock, err := desCipher.EncryptBlock([]byte(plain.DES))
		if err != nil {
			return err
		}
		rijndaelBlock, err := rijndaelCipher.EncryptBlock([]byte(plain.Rijndael))
		if err != nil {
			return err
		}
		return encoder.Encode(blocks{DES: desBlock, Rijndael: rijndaelBlock})
	}
	receive := func(expected messages) error {
		var encrypted blocks
		if err := decoder.Decode(&encrypted); err != nil {
			return err
		}
		if err := verifyBlock("DES", desCipher, encrypted.DES, expected.DES); err != nil {
			return err
		}
		return verifyBlock("Rijndael", rijndaelCipher, encrypted.Rijndael, expected.Rijndael)
	}
	if initiator {
		if err := send(request); err != nil {
			return err
		}
		return receive(response)
	}
	if err := receive(request); err != nil {
		return err
	}
	return send(response)
}

func verifyBlock(name string, cipher cipherapi.SymmetricCipher, encrypted []byte, expected string) error {
	decrypted, err := cipher.DecryptBlock(encrypted)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if string(decrypted) != expected {
		return fmt.Errorf("%s: decrypted block does not match", name)
	}
	return nil
}
