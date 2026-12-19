package ige

import (
	"bytes"
	"crypto/aes"
	"testing"
)

func TestDecryptAES256Blocks(t *testing.T) {
	key, iv, ciphertext := aes256IGEDecryptTestInput(16 * 16)

	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	want := make([]byte, len(ciphertext))
	DecryptBlocks(block, iv, want, ciphertext)

	got := make([]byte, len(ciphertext))
	DecryptAES256Blocks(key, iv, got, ciphertext)
	if !bytes.Equal(got, want) {
		t.Fatal("AES-256 IGE decrypt result differs from DecryptBlocks")
	}
}

func TestDecryptAES256BlocksOverlapPanics(t *testing.T) {
	key, iv, _ := aes256IGEDecryptTestInput(48)

	assertPanics := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Fatalf("%s: expected panic", name)
			}
		}()
		fn()
	}

	buf := make([]byte, 48)
	assertPanics("exact overlap", func() {
		DecryptAES256Blocks(key, iv, buf[:32], buf[:32])
	})
	assertPanics("dst ahead partial overlap", func() {
		DecryptAES256Blocks(key, iv, buf[16:48], buf[:32])
	})
	assertPanics("src ahead partial overlap", func() {
		DecryptAES256Blocks(key, iv, buf[:32], buf[16:48])
	})
	assertPanics("iv overlaps dst", func() {
		ivBuf := make([]byte, 32)
		src := make([]byte, 32)
		DecryptAES256Blocks(key, ivBuf, ivBuf, src)
	})

	// Empty input is a valid no-op even when slices share a base pointer.
	DecryptAES256Blocks(key, iv, buf[:0], buf[:0])
}

func aes256IGEDecryptTestInput(size int) (key, iv, ciphertext []byte) {
	key = make([]byte, 32)
	iv = make([]byte, 32)
	ciphertext = make([]byte, size)
	for i := range key {
		key[i] = byte(i*3 + 1)
	}
	for i := range iv {
		iv[i] = byte(i*5 + 2)
	}
	for i := range ciphertext {
		ciphertext[i] = byte(i*7 + 3)
	}
	return key, iv, ciphertext
}
