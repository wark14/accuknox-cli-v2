// SPDX-License-Identifier: Apache-2.0
// Copyright 2024 Authors of KubeArmor

package sign

import (
	"bytes"
	"crypto"
	"encoding/base64"
	"fmt"

	cosigncrypto "github.com/sigstore/cosign/v2/pkg/cosign"
	"github.com/sigstore/sigstore/pkg/cryptoutils"
	"github.com/sigstore/sigstore/pkg/signature"
)

// BatchSigner signs several documents with one ephemeral key pair. Signing each
// document with SignBytes(GenerateKey) would create a new key for every document,
// so a batch could not be checked with one public key.
type BatchSigner struct {
	sv     signature.SignerVerifier
	PubPEM []byte
}

// NewBatchSigner creates the key pair for one batch.
func NewBatchSigner() (*BatchSigner, error) {
	privKey, err := cosigncrypto.GeneratePrivateKey()
	if err != nil {
		return nil, fmt.Errorf("sign: generating private key: %w", err)
	}
	sv, err := signature.LoadECDSASignerVerifier(privKey, crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("sign: loading signer: %w", err)
	}
	pub, err := cryptoutils.MarshalPublicKeyToPEM(privKey.Public())
	if err != nil {
		return nil, fmt.Errorf("sign: marshaling public key: %w", err)
	}
	return &BatchSigner{sv: sv, PubPEM: pub}, nil
}

// Sign returns the base-64 signature of data under the batch key.
func (b *BatchSigner) Sign(data []byte) (string, error) {
	sig, err := b.sv.SignMessage(bytes.NewReader(data))
	if err != nil {
		return "", fmt.Errorf("sign: signing: %w", err)
	}
	return base64.StdEncoding.EncodeToString(sig), nil
}
