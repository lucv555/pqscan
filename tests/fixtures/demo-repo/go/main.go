package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/tls"
)

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	e, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = md5.Sum([]byte("x"))
	h := sha1.New()
	dk, _ := mlkem.GenerateKey768()
	cfg := &tls.Config{MinVersion: tls.VersionTLS10}
	_, _, _, _, _ = k, e, h, dk, cfg
}
