package ownerpolicy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"fmt"
)

// AlgorithmECDSAP384 is the one signature algorithm that ES takes of an owner
// key: ECDSA with a P-384 key over the SHA-384 of the signing input, in ASN.1
// form.
//
// Another algorithm is another value here, a case in OwnerKey.verifier and one
// in algorithmOf, and MaxSignatureBytes grows to its longest signature. The
// document, the signing input and the installation database stay as they are.
//
// ES checks every stored revision again at each start. So an algorithm that has
// become too weak stays here, and es policy install refuses a new revision with
// it.
const AlgorithmECDSAP384 = "ecdsa-p384-sha384"

// MaxSignatureBytes is the longest signature of an algorithm that ES takes: a
// P-384 one in ASN.1 form.
const MaxSignatureBytes = 104

// verifier returns what checks a signature of the key over a signing input,
// by the algorithm that the key names. The key has to be one of that algorithm,
// in the one spelling that x509.MarshalPKIXPublicKey writes, so two names never
// hide one key.
func (k OwnerKey) verifier() (func(input, signature []byte) bool, error) {
	der, err := k.der()
	if err != nil {
		return nil, err
	}
	switch k.Algorithm {
	case AlgorithmECDSAP384:
		parsed, err := x509.ParsePKIXPublicKey(der)
		public, ok := parsed.(*ecdsa.PublicKey)
		if err != nil || !ok || algorithmOf(public) != k.Algorithm {
			return nil, fmt.Errorf("the public key of owner key %s is not one of the algorithm %s, which it names", k.Name, k.Algorithm)
		}
		if canonical, err := x509.MarshalPKIXPublicKey(public); err != nil || !bytes.Equal(canonical, der) {
			return nil, fmt.Errorf("the public key of owner key %s is not written the one way ES takes: make the policy with es policy draft", k.Name)
		}
		return func(input, signature []byte) bool {
			digest := sha512.Sum384(input)
			return ecdsa.VerifyASN1(public, digest[:], signature)
		}, nil
	default:
		return nil, fmt.Errorf("owner key %s has the algorithm %q, and this ES takes only %s", k.Name, k.Algorithm, AlgorithmECDSAP384)
	}
}

// algorithmOf returns the algorithm that a public key signs with, and "" for a
// key that ES does not take.
func algorithmOf(public any) string {
	if key, ok := public.(*ecdsa.PublicKey); ok && key != nil && key.Curve == elliptic.P384() {
		return AlgorithmECDSAP384
	}
	return ""
}

// NewOwnerKey names a public key, as x509.ParsePKIXPublicKey returns one, as an
// owner key.
func NewOwnerKey(name, role string, public any) (OwnerKey, error) {
	algorithm := algorithmOf(public)
	if algorithm == "" {
		return OwnerKey{}, fmt.Errorf("owner key %s is not an ECDSA P-384 key, the one kind ES takes", name)
	}
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil {
		return OwnerKey{}, fmt.Errorf("owner key %s: %w", name, err)
	}
	return OwnerKey{Name: name, Role: role, Algorithm: algorithm, PublicKey: base64.StdEncoding.EncodeToString(der)}, nil
}
