// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package sign

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"testing"
)

func TestBatchSignerUsesOneKeyForTheBatch(t *testing.T) {
	bs, err := NewBatchSigner()
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(bs.PubPEM)
	if block == nil {
		t.Fatal("public key is not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ecPub := pub.(*ecdsa.PublicKey)
	for _, doc := range []string{`{"a":1}`, `{"b":2}`} {
		sigB64, err := bs.Sign([]byte(doc))
		if err != nil {
			t.Fatal(err)
		}
		sig, err := base64.StdEncoding.DecodeString(sigB64)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256([]byte(doc))
		if !ecdsa.VerifyASN1(ecPub, digest[:], sig) {
			t.Errorf("signature for %s does not verify with the batch key", doc)
		}
	}
}
