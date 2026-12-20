package main

import (
	"bytes"
	"fmt"
	"io"
	"os"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/term"
)

// Hash one line. Preserve password whitespace and reject multiple lines or a
// 73rd password byte even when input is redirected from a file or pipe.
func hashPassword(in *os.File, out, prompt io.Writer) error {
	var password []byte
	var err error
	if fd := int(in.Fd()); term.IsTerminal(fd) {
		fmt.Fprint(prompt, "Password: ")
		password, err = term.ReadPassword(fd)
		fmt.Fprintln(prompt)
	} else {
		password, err = io.ReadAll(io.LimitReader(in, 72+3))
		if bytes.HasSuffix(password, []byte("\n")) {
			password = bytes.TrimSuffix(password[:len(password)-1], []byte("\r"))
		}
	}
	defer clear(password)
	if err != nil {
		return err
	}
	if len(password) == 0 || len(password) > 72 || bytes.ContainsAny(password, "\r\n") {
		return fmt.Errorf("enter one password of 1 to 72 bytes")
	}
	hash, err := bcrypt.GenerateFromPassword(password, bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, string(hash))
	return err
}
