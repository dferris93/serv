package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"serv/internal/config"
	"serv/internal/security"
)

func TestHashPasswordInput(t *testing.T) {
	name := filepath.Join(t.TempDir(), "input")
	password := " " + strings.Repeat("x", 70) + " "
	for _, input := range []string{password + "\r\n", "", "\n", "a\nb", password + "?", password + "?\r\n"} {
		if err := os.WriteFile(name, []byte(input), 0600); err != nil {
			t.Fatal(err)
		}
		in, err := os.Open(name)
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		err = hashPassword(in, &out, io.Discard)
		in.Close()
		if input == password+"\r\n" {
			if err != nil || bcrypt.CompareHashAndPassword(bytes.TrimSpace(out.Bytes()), []byte(password)) != nil {
				t.Fatal("stdin whitespace lost or hash invalid")
			}
		} else if err == nil || out.Len() != 0 {
			t.Error("invalid stdin accepted or sent to output")
		}
	}
}

func TestPasswordHashSources(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("test password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("SERV_TEST_HASH", string(hash))
	path := filepath.Join(t.TempDir(), "credentials")
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"passwordhash":"` + string(hash) + `"}`)
	logger, logs := newTestLogger()
	for _, source := range []string{string(hash), "env:SERV_TEST_HASH", "file:" + path} {
		cfg := config.Config{Username: "reader", PasswordHash: source}
		inputs, err := security.ResolveSensitiveFiles(configurationInputs(cfg))
		if err != nil || source == "file:"+path && len(inputs) != 1 {
			t.Fatal("credential file missing from sensitive inputs")
		}
		creds, err := resolveBasicAuthCredentials(logger, cfg, inputs...)
		if err != nil || creds.PasswordHash != string(hash) || creds.Password != "" || creds.Username != "reader" {
			t.Fatalf("wrong credential resolution: %v", err)
		}
	}
	for _, invalid := range []string{`{}`, `{"passwordhash":"bad"}`, `{"password":"","passwordhash":"` + string(hash) + `"}`,
		`{"pass_wordhash":"` + string(hash) + `"}`, `{"passwordhash":"bad","passwordhash":"` + string(hash) + `"}`,
		`{"passwordhash":"bad","PasswordHash":"` + string(hash) + `"}`,
		`{"password":"plain","passwordhash":"` + string(hash) + `"}`} {
		write(invalid)
		if _, err := resolveBasicAuthCredentials(logger, config.Config{Username: "reader", PasswordHash: "file:" + path}); err == nil {
			t.Error("invalid credential file accepted")
		} else if strings.Contains(err.Error(), string(hash)) {
			t.Fatal("hash exposed in error")
		}
	}
	if strings.Contains(logs.String(), string(hash)) {
		t.Fatal("hash exposed in log")
	}
}
