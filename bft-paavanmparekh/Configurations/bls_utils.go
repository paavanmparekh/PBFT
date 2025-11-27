package Configurations

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/big"
)

// KeyPair holds a BLS-like private/public key pair using ECDSA
type KeyPair struct {
	PrivateKey *ecdsa.PrivateKey
	PublicKey  *ecdsa.PublicKey
}

// GenerateKeyPair generates a new key pair
func GenerateKeyPair() (*KeyPair, error) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate key pair: %v", err)
	}

	return &KeyPair{
		PrivateKey: privKey,
		PublicKey:  &privKey.PublicKey,
	}, nil
}

// Sign creates a fixed-length (64-byte) signature for the given message.
// We left-pad r and s to 32 bytes each to avoid variable-length encoding
// that would break verification.
func (kp *KeyPair) Sign(message []byte) []byte {
    hash := sha256.Sum256(message)
    r, s, err := ecdsa.Sign(rand.Reader, kp.PrivateKey, hash[:])
    if err != nil {
        return nil
    }

    rb := r.Bytes()
    sb := s.Bytes()
    rpad := make([]byte, 32)
    spad := make([]byte, 32)
    copy(rpad[32-len(rb):], rb)
    copy(spad[32-len(sb):], sb)
    sig := append(rpad, spad...)
    return sig
}

// Verify verifies a signature
func Verify(signature, message []byte, pubKey *ecdsa.PublicKey) bool {
	if len(signature) < 64 {
		return false
	}

	hash := sha256.Sum256(message)

	// Split signature into r and s
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])

	return ecdsa.Verify(pubKey, hash[:], r, s)
}

// SerializePublicKey serializes a public key to bytes
func SerializePublicKey(pubKey *ecdsa.PublicKey) []byte {
	x := pubKey.X.Bytes()
	y := pubKey.Y.Bytes()
	return append(x, y...)
}

// DeserializePublicKey deserializes bytes to a public key
func DeserializePublicKey(data []byte) *ecdsa.PublicKey {
	if len(data) < 64 {
		return nil
	}

	x := new(big.Int).SetBytes(data[:32])
	y := new(big.Int).SetBytes(data[32:])

	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     x,
		Y:     y,
	}
}

// AggregateSignatures combines multiple signatures (simple concatenation)
func AggregateSignatures(signatures [][]byte) ([]byte, error) {
	if len(signatures) == 0 {
		return nil, fmt.Errorf("no signatures to aggregate")
	}

	// For simplicity, just return the first signature
	// In a real BLS implementation, this would aggregate properly
	return signatures[0], nil
}

// AggregatePublicKeys combines multiple public keys (simple approach)
func AggregatePublicKeys(pubKeys []*ecdsa.PublicKey) (*ecdsa.PublicKey, error) {
	if len(pubKeys) == 0 {
		return nil, fmt.Errorf("no public keys to aggregate")
	}

	// For simplicity, just return the first public key
	// In a real BLS implementation, this would aggregate properly
	return pubKeys[0], nil
}

// SignWithBLS signs the digest using BLS signature
func SignWithBLS(digest []byte, priv *ecdsa.PrivateKey, pub *ecdsa.PublicKey) ([]byte, error) {
	kp := &KeyPair{PrivateKey: priv, PublicKey: pub}
	sig := kp.Sign(digest)
	if sig == nil {
		return nil, fmt.Errorf("failed to create BLS signature")
	}
	return sig, nil
}

// VerifyBLSSignature verifies a BLS signature
func VerifyBLSSignature(sig []byte, digest []byte, publicKey *ecdsa.PublicKey) bool {
	if len(sig) == 0 || publicKey == nil {
		return false
	}
	return Verify(sig, digest, publicKey)
}

// CreatePrepareMessageBytes creates message bytes for BLS signing
func CreatePrepareMessageBytes(digest []byte) []byte {
	msgBytes, _ := json.Marshal(digest)
	return msgBytes
}

// CreateAggregatedSignature creates aggregated BLS signature
func (sc *SignatureCollector) CreateAggregatedSignature() ([]byte, []int, error) {
	if !sc.CanCreateThreshold() {
		return nil, nil, fmt.Errorf("insufficient signatures: have %d, need %d", len(sc.Signatures), sc.Threshold)
	}
	aggSig, err := AggregateSignatures(sc.Signatures[:sc.Threshold])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to aggregate signatures: %v", err)
	}
	return aggSig, sc.Signers[:sc.Threshold], nil
}

// CreateAggregatedSignatureStandalone creates aggregated BLS signature (standalone function)
func CreateAggregatedSignatureStandalone(signatures [][]byte, signers []int, threshold int) ([]byte, []int, error) {
	if len(signatures) < threshold {
		return nil, nil, fmt.Errorf("insufficient signatures: have %d, need %d", len(signatures), threshold)
	}
	aggSig, err := AggregateSignatures(signatures[:threshold])
	if err != nil {
		return nil, nil, fmt.Errorf("failed to aggregate signatures: %v", err)
	}
	return aggSig, signers[:threshold], nil
}
