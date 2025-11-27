package Configurations

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"io/ioutil"
	"math/big"
	"os"
)

// SignRequest signs a request using client's private key
func SignRequest(req Request, priv *ecdsa.PrivateKey) ([]byte, error) {
	if priv == nil {
		return nil, fmt.Errorf("no private key available")
	}
	
	// Create message to sign from request data
	message := CreateRequestMessageBytes(req)
	digest := ComputeRequestDigest(message)
	
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ R, S *big.Int }{r, s})
}

// VerifyRequestSignature verifies a client request signature
func VerifyRequestSignature(req Request, pubKey *ecdsa.PublicKey) bool {
	if len(req.Signature) == 0 || pubKey == nil {
		return false
	}
	
	// Create message from request data (excluding signature)
	message := CreateRequestMessageBytes(req)
	digest := ComputeRequestDigest(message)
	
	// decode ASN.1 signature
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(req.Signature, &rs); err != nil {
		return false
	}
	return ecdsa.Verify(pubKey, digest, rs.R, rs.S)
}

// CreateRequestMessageBytes creates message bytes for request signing
func CreateRequestMessageBytes(req Request) []byte {
	message := fmt.Sprintf("%s_%s_%d_%d_%s", 
		req.Txn.Sender, req.Txn.Receiver, req.Txn.Amount, req.Timestamp, req.ReplyAddr)
	return []byte(message)
}

// ComputeRequestDigest computes SHA256 digest of request message
func ComputeRequestDigest(message []byte) []byte {
	h := sha256.New()
	h.Write(message)
	return h.Sum(nil)
}

// SignDigest signs the digest using ECDSA private key and returns ASN.1-encoded signature
func SignDigest(digest []byte, priv *ecdsa.PrivateKey) ([]byte, error) {
	if priv == nil {
		return nil, fmt.Errorf("no private key available")
	}
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest)
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(struct{ R, S *big.Int }{r, s})
}

// VerifySignature verifies ECDSA signature
func VerifySignature(sig []byte, digest []byte, pubKey *ecdsa.PublicKey) bool {
	if len(sig) == 0 || pubKey == nil {
		return false
	}
	// decode ASN.1 signature
	var rs struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &rs); err != nil {
		return false
	}
	return ecdsa.Verify(pubKey, digest, rs.R, rs.S)
}

// LoadKeys loads PEM-encoded keys from disk
func LoadKeys(dir string, nodeId int) (map[int]*ecdsa.PublicKey, *ecdsa.PrivateKey, *ecdsa.PublicKey, error) {
	configs := DefaultConfigs()
	publicKeys := make(map[int]*ecdsa.PublicKey)
	
	// Load all public keys
	for _, cfg := range configs {
		pubPath := fmt.Sprintf("%s/node_%d_pub.pem", dir, cfg.NodeId)
		data, err := ioutil.ReadFile(pubPath)
		if err != nil {
			continue
		}
		block, _ := pem.Decode(data)
		if block == nil {
			continue
		}
		pubIfc, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			continue
		}
		if pk, ok := pubIfc.(*ecdsa.PublicKey); ok {
			publicKeys[cfg.NodeId] = pk
		}
	}

	// Load this node's private key
	var priv *ecdsa.PrivateKey
	var pub *ecdsa.PublicKey
	privPath := fmt.Sprintf("%s/node_%d_priv.pem", dir, nodeId)
	data, err := ioutil.ReadFile(privPath)
	if err == nil {
		block, _ := pem.Decode(data)
		if block != nil {
			if key, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				priv = key
				pub = &key.PublicKey
			} else if keyIfc, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				if pk, ok := keyIfc.(*ecdsa.PrivateKey); ok {
					priv = pk
					pub = &pk.PublicKey
				}
			}
		}
	}

	return publicKeys, priv, pub, nil
}

// LoadClientKeys loads PEM-encoded client keys from disk
func LoadClientKeys(dir string) (map[string]*ecdsa.PublicKey, error) {
	clientPublicKeys := make(map[string]*ecdsa.PublicKey)
	
	// Load all client public keys (A through J)
	for clientID := 'A'; clientID <= 'J'; clientID++ {
		client := string(clientID)
		pubPath := fmt.Sprintf("%s/client_%s_pub.pem", dir, client)
		data, err := ioutil.ReadFile(pubPath)
		if err != nil {
			continue
		}
		block, _ := pem.Decode(data)
		if block == nil {
			continue
		}
		pubIfc, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			continue
		}
		if pk, ok := pubIfc.(*ecdsa.PublicKey); ok {
			clientPublicKeys[client] = pk
		}
	}

	return clientPublicKeys, nil
}

// LoadClientPrivateKey loads a specific client's private key
func LoadClientPrivateKey(dir string, clientID string) (*ecdsa.PrivateKey, *ecdsa.PublicKey, error) {
	privPath := fmt.Sprintf("%s/client_%s_priv.pem", dir, clientID)
	data, err := ioutil.ReadFile(privPath)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read private key for client %s: %v", clientID, err)
	}
	
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, nil, fmt.Errorf("failed to decode PEM block for client %s", clientID)
	}
	
	key, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		// Try PKCS8 format
		keyIfc, err2 := x509.ParsePKCS8PrivateKey(block.Bytes)
		if err2 != nil {
			return nil, nil, fmt.Errorf("failed to parse private key for client %s: %v", clientID, err)
		}
		if pk, ok := keyIfc.(*ecdsa.PrivateKey); ok {
			return pk, &pk.PublicKey, nil
		}
		return nil, nil, fmt.Errorf("invalid private key type for client %s", clientID)
	}
	
	return key, &key.PublicKey, nil
}

// GenerateAndSaveKeys generates and saves ECDSA keys for nodes and clients
func GenerateAndSaveKeys(dir string) error {
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create dir %s: %v", dir, err)
	}
	
	// Generate node keys (1-7)
	for i := 1; i <= 7; i++ {
		if err := generateKeyPair(fmt.Sprintf("node_%d", i), dir); err != nil {
			return fmt.Errorf("failed to generate node %d keys: %v", i, err)
		}
	}
	
	// Generate client keys (A-J)
	for clientID := 'A'; clientID <= 'J'; clientID++ {
		if err := generateKeyPair(fmt.Sprintf("client_%s", string(clientID)), dir); err != nil {
			return fmt.Errorf("failed to generate client %s keys: %v", string(clientID), err)
		}
	}
	
	return nil
}

func generateKeyPair(name, dir string) error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	
	// Save private key
	privDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	privPath := fmt.Sprintf("%s/%s_priv.pem", dir, name)
	if err := writePEM(privPath, "EC PRIVATE KEY", privDER); err != nil {
		return err
	}
	
	// Save public key
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return err
	}
	pubPath := fmt.Sprintf("%s/%s_pub.pem", dir, name)
	return writePEM(pubPath, "PUBLIC KEY", pubDER)
}

func writePEM(path, blockType string, derBytes []byte) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	b := &pem.Block{Type: blockType, Bytes: derBytes}
	return pem.Encode(f, b)
}