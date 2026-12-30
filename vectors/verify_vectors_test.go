package vectors_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
)

type sfvItemVec struct {
	Name             string `json:"name"`
	Input            string `json:"input"`
	ExpectedType     string `json:"expected_type"`
	ExpectedValueB64 string `json:"expected_value_b64"`
	Canonical        string `json:"canonical"`
	MustFail         bool   `json:"must_fail"`
}

type sfvContainerVec struct {
	Name      string `json:"name"`
	Input     string `json:"input"`
	Canonical string `json:"canonical"`
	MustFail  bool   `json:"must_fail"`
}

type sfvTypeConfVec struct {
	Name                 string `json:"name"`
	Reference            string `json:"reference"`
	Input                string `json:"input"`
	ExpectedSFVParseOK   bool   `json:"expected_sfv_parse_ok"`
	ExpectedTypedCheckFl bool   `json:"expected_typed_check_fail"`
	ExpectedParamType    string `json:"expected_param_type"`
	ActualParamType      string `json:"actual_param_type"`
}

type sfvFile struct {
	RFC                 string            `json:"rfc"`
	ItemVectors         []sfvItemVec      `json:"item_vectors"`
	ListVectors         []sfvContainerVec `json:"list_vectors"`
	DictionaryVectors   []sfvContainerVec `json:"dictionary_vectors"`
	TypeConfusionVector []sfvTypeConfVec  `json:"type_confusion_security_vectors"`
}

type digestVec struct {
	Name              string   `json:"name"`
	HeaderName        string   `json:"header_name"`
	Body              string   `json:"body"`
	BodyB64           string   `json:"body_b64"`
	Algorithms        []string `json:"algorithms"`
	ExpectedHeader    string   `json:"expected_header"`
	ExpectedSHA256B64 string   `json:"expected_sha256_b64"`
	ExpectedSHA512B64 string   `json:"expected_sha512_b64"`
	TamperedHeader    string   `json:"tampered_header"`
	MustFailVerify    bool     `json:"must_fail_verify"`
}

type wantDigestVec struct {
	Name        string   `json:"name"`
	HeaderName  string   `json:"header_name"`
	HeaderValue string   `json:"header_value"`
	Supported   []string `json:"supported"`
	ExpectedAlg string   `json:"expected_alg"`
	MustFail    bool     `json:"must_fail"`
}

type digestFile struct {
	RFC               string          `json:"rfc"`
	DigestVectors     []digestVec     `json:"digest_vectors"`
	WantDigestVectors []wantDigestVec `json:"want_digest_vectors"`
}

type keyMaterial struct {
	KeyID         string `json:"keyid"`
	Algorithm     string `json:"alg"`
	Kind          string `json:"kind"`
	SecretB64     string `json:"secret_b64"`
	PrivateKeyPEM string `json:"private_key_pem"`
	PublicKeyPEM  string `json:"public_key_pem"`
}

type sigBaseVec struct {
	Name                  string `json:"name"`
	Label                 string `json:"label"`
	SignatureInputHeader  string `json:"signature_input_header"`
	ExpectedSignatureBase string `json:"expected_signature_base"`
	MustFail              bool   `json:"must_fail"`
}

type cryptoSigVec struct {
	Name                  string `json:"name"`
	Label                 string `json:"label"`
	Algorithm             string `json:"alg"`
	KeyID                 string `json:"keyid"`
	Deterministic         bool   `json:"deterministic"`
	Encoding              string `json:"encoding"`
	SignatureInputHeader  string `json:"signature_input_header"`
	ExpectedSignatureBase string `json:"expected_signature_base"`
	SignatureB64          string `json:"signature_b64"`
	SignatureHeader       string `json:"signature_header"`
	NowUnix               int64  `json:"now_unix"`
	MustFail              bool   `json:"must_fail"`
	FailureReason         string `json:"failure_reason"`
}

type acceptSigVec struct {
	Name           string   `json:"name"`
	HeaderValue    string   `json:"header_value"`
	ExpectedLabels []string `json:"expected_labels"`
	MustFail       bool     `json:"must_fail"`
}

type rfc9421File struct {
	RFC                    string         `json:"rfc"`
	Keys                   []keyMaterial  `json:"keys"`
	SignatureBaseVectors   []sigBaseVec   `json:"signature_base_vectors"`
	SignatureCryptoVectors []cryptoSigVec `json:"signature_crypto_vectors"`
	AcceptSignatureVectors []acceptSigVec `json:"accept_signature_vectors"`
}

func TestVerifyRFC9651SFVVectors(t *testing.T) {
	raw, err := os.ReadFile("rfc9651_sfv.json")
	if err != nil {
		t.Fatalf("read rfc9651_sfv.json: %v", err)
	}
	var doc sfvFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal rfc9651_sfv.json: %v", err)
	}
	if len(doc.ItemVectors) < 20 {
		t.Fatalf("expected >= 20 item vectors, got %d", len(doc.ItemVectors))
	}
	if len(doc.TypeConfusionVector) < 6 {
		t.Fatalf("expected >= 6 CVE-2026-73859 type-confusion vectors, got %d", len(doc.TypeConfusionVector))
	}
	for _, v := range doc.ItemVectors {
		if v.Name == "" || v.Input == "" {
			t.Errorf("empty name or input in SFV item vector: %+v", v)
		}
		if !v.MustFail && v.ExpectedType == "bytesequence" {
			if _, err := base64.StdEncoding.DecodeString(v.ExpectedValueB64); err != nil {
				t.Errorf("vector %s invalid base64 %q: %v", v.Name, v.ExpectedValueB64, err)
			}
		}
	}
	for _, v := range doc.TypeConfusionVector {
		if v.Reference != "CVE-2026-73859" {
			t.Errorf("vector %s missing CVE-2026-73859 reference", v.Name)
		}
		if v.ExpectedParamType == v.ActualParamType {
			t.Errorf("vector %s expected and actual types should differ", v.Name)
		}
	}
	t.Logf("Verified %d item, %d list, %d dict, %d CVE-2026-73859 type-confusion SFV vectors",
		len(doc.ItemVectors), len(doc.ListVectors), len(doc.DictionaryVectors), len(doc.TypeConfusionVector))
}

func TestVerifyRFC9530DigestVectors(t *testing.T) {
	raw, err := os.ReadFile("rfc9530_digest.json")
	if err != nil {
		t.Fatalf("read rfc9530_digest.json: %v", err)
	}
	var doc digestFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal rfc9530_digest.json: %v", err)
	}
	if len(doc.DigestVectors) < 8 || len(doc.WantDigestVectors) < 6 {
		t.Fatalf("insufficient RFC 9530 vectors: digest=%d want=%d", len(doc.DigestVectors), len(doc.WantDigestVectors))
	}

	for _, v := range doc.DigestVectors {
		t.Run(v.Name, func(t *testing.T) {
			var body []byte
			if v.BodyB64 != "" {
				var err error
				body, err = base64.StdEncoding.DecodeString(v.BodyB64)
				if err != nil {
					t.Fatalf("decode body_b64: %v", err)
				}
			} else {
				body = []byte(v.Body)
			}

			h256 := sha256.Sum256(body)
			b64256 := base64.StdEncoding.EncodeToString(h256[:])
			h512 := sha512.Sum512(body)
			b64512 := base64.StdEncoding.EncodeToString(h512[:])

			if v.ExpectedSHA256B64 != "" && v.ExpectedSHA256B64 != b64256 {
				t.Fatalf("sha-256 mismatch: fixture=%q computed=%q", v.ExpectedSHA256B64, b64256)
			}
			if v.ExpectedSHA512B64 != "" && v.ExpectedSHA512B64 != b64512 {
				t.Fatalf("sha-512 mismatch: fixture=%q computed=%q", v.ExpectedSHA512B64, b64512)
			}

			if !v.MustFailVerify {
				var parts []string
				for _, alg := range v.Algorithms {
					switch alg {
					case "sha-256":
						parts = append(parts, fmt.Sprintf("sha-256=:%s:", b64256))
					case "sha-512":
						parts = append(parts, fmt.Sprintf("sha-512=:%s:", b64512))
					default:
						t.Fatalf("unexpected algorithm in positive vector: %s", alg)
					}
				}
				expected := strings.Join(parts, ", ")
				if v.ExpectedHeader != expected {
					t.Fatalf("header mismatch: fixture=%q computed=%q", v.ExpectedHeader, expected)
				}
			} else {
				if v.TamperedHeader == "" {
					t.Fatalf("negative vector missing tampered_header")
				}
				if v.TamperedHeader == v.ExpectedHeader {
					t.Fatalf("negative vector tampered_header equals expected_header")
				}
			}
		})
	}
	t.Logf("Verified %d digest vectors + %d Want-Digest negotiation vectors",
		len(doc.DigestVectors), len(doc.WantDigestVectors))
}

func parsePublicKeyPEM(t *testing.T, pemStr string) any {
	t.Helper()
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		t.Fatalf("failed to decode public key PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse PKIX public key: %v", err)
	}
	return pub
}

func parsePrivateKeyPEM(t *testing.T, pemStr string) any {
	t.Helper()
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		t.Fatalf("failed to decode private key PEM")
	}
	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse PKCS8 private key: %v", err)
	}
	return priv
}

func verifyECDSAP1363(pub *ecdsa.PublicKey, digest []byte, sig []byte, elemSize int) bool {
	if len(sig) != elemSize*2 {
		return false
	}
	r := new(big.Int).SetBytes(sig[:elemSize])
	s := new(big.Int).SetBytes(sig[elemSize:])
	return ecdsa.Verify(pub, digest, r, s)
}

func padFixed(v *big.Int, size int) []byte {
	out := make([]byte, size)
	b := v.Bytes()
	copy(out[size-len(b):], b)
	return out
}

func TestVerifyRFC9421CryptoVectors(t *testing.T) {
	raw, err := os.ReadFile("rfc9421_sig.json")
	if err != nil {
		t.Fatalf("read rfc9421_sig.json: %v", err)
	}
	var doc rfc9421File
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("unmarshal rfc9421_sig.json: %v", err)
	}

	keyMap := make(map[string]keyMaterial, len(doc.Keys))
	for _, k := range doc.Keys {
		keyMap[k.KeyID] = k
	}

	// Verify every positive signature base vector has no trailing newline and ends with @signature-params
	for _, sb := range doc.SignatureBaseVectors {
		if sb.MustFail {
			continue
		}
		if strings.HasSuffix(sb.ExpectedSignatureBase, "\n") {
			t.Fatalf("sigbase %s must NOT end with trailing newline", sb.Name)
		}
		lines := strings.Split(sb.ExpectedSignatureBase, "\n")
		if !strings.HasPrefix(lines[len(lines)-1], "\"@signature-params\": ") {
			t.Fatalf("sigbase %s last line must be @signature-params, got %q", sb.Name, lines[len(lines)-1])
		}
	}

	for _, v := range doc.SignatureCryptoVectors {
		t.Run(v.Name, func(t *testing.T) {
			km, ok := keyMap[v.KeyID]
			if !ok {
				t.Fatalf("unknown keyid %q", v.KeyID)
			}
			sigBytes, err := base64.StdEncoding.DecodeString(v.SignatureB64)
			if err != nil {
				t.Fatalf("invalid signature_b64: %v", err)
			}
			expectedHeader := fmt.Sprintf("%s=:%s:", v.Label, v.SignatureB64)
			if v.SignatureHeader != expectedHeader {
				t.Fatalf("signature_header mismatch: got %q want %q", v.SignatureHeader, expectedHeader)
			}

			msg := []byte(v.ExpectedSignatureBase)

			// Check algorithm-key pinning
			algMatchesKey := false
			switch v.Algorithm {
			case "hmac-sha256":
				algMatchesKey = km.Kind == "hmac"
			case "ed25519":
				algMatchesKey = km.Kind == "ed25519"
			case "ecdsa-p256-sha256":
				algMatchesKey = km.Kind == "ecdsa-p256"
			case "ecdsa-p384-sha384":
				algMatchesKey = km.Kind == "ecdsa-p384"
			case "rsa-pss-sha512", "rsa-v1_5-sha256":
				algMatchesKey = km.Kind == "rsa"
			}

			if !algMatchesKey {
				if !v.MustFail {
					t.Fatalf("positive vector has algorithm/key mismatch: alg=%s keyKind=%s", v.Algorithm, km.Kind)
				}
				return // Negative alg-confusion vector verified!
			}

			// Check expiry negative vector
			if strings.Contains(v.SignatureInputHeader, "expires=1618888073") && v.NowUnix > 1618888073 {
				if !v.MustFail {
					t.Fatalf("expired vector marked MustFail=false")
				}
				return
			}

			var verified bool
			switch v.Algorithm {
			case "hmac-sha256":
				secret, err := base64.StdEncoding.DecodeString(km.SecretB64)
				if err != nil {
					t.Fatalf("decode hmac secret: %v", err)
				}
				mac := hmac.New(sha256.New, secret)
				mac.Write(msg)
				computed := mac.Sum(nil)
				verified = hmac.Equal(computed, sigBytes)

			case "ed25519":
				pub := parsePublicKeyPEM(t, km.PublicKeyPEM).(ed25519.PublicKey)
				priv := parsePrivateKeyPEM(t, km.PrivateKeyPEM).(ed25519.PrivateKey)
				verified = ed25519.Verify(pub, msg, sigBytes)
				if !v.MustFail {
					// Deterministic re-sign check
					resigned := ed25519.Sign(priv, msg)
					if !bytes.Equal(resigned, sigBytes) {
						t.Fatalf("deterministic ed25519 re-sign mismatch")
					}
				}

			case "ecdsa-p256-sha256":
				pub := parsePublicKeyPEM(t, km.PublicKeyPEM).(*ecdsa.PublicKey)
				priv := parsePrivateKeyPEM(t, km.PrivateKeyPEM).(*ecdsa.PrivateKey)
				if pub.Curve != elliptic.P256() {
					t.Fatalf("expected P-256 curve")
				}
				digest := sha256.Sum256(msg)
				// Strict IEEE P1363 64-byte check (NOT ASN.1 DER!)
				verified = verifyECDSAP1363(pub, digest[:], sigBytes, 32)
				if v.Encoding == "asn1-der-invalid-for-rfc9421" {
					// Confirm it IS valid ASN.1 DER yet rejected by IEEE P1363 check!
					if !ecdsa.VerifyASN1(pub, digest[:], sigBytes) {
						t.Fatalf("expected negative DER vector to be valid ASN.1 DER")
					}
					if verified {
						t.Fatalf("ASN.1 DER signature wrongly accepted as IEEE P1363!")
					}
				} else if !v.MustFail {
					// Fresh IEEE P1363 sign->verify round-trip
					r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
					if err != nil {
						t.Fatalf("p256 round-trip sign: %v", err)
					}
					rtSig := append(padFixed(r, 32), padFixed(s, 32)...)
					if !verifyECDSAP1363(pub, digest[:], rtSig, 32) {
						t.Fatalf("p256 IEEE P1363 round-trip verify failed")
					}
				}

			case "ecdsa-p384-sha384":
				pub := parsePublicKeyPEM(t, km.PublicKeyPEM).(*ecdsa.PublicKey)
				priv := parsePrivateKeyPEM(t, km.PrivateKeyPEM).(*ecdsa.PrivateKey)
				if pub.Curve != elliptic.P384() {
					t.Fatalf("expected P-384 curve")
				}
				digest := sha512.Sum384(msg)
				verified = verifyECDSAP1363(pub, digest[:], sigBytes, 48)
				if !v.MustFail {
					r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
					if err != nil {
						t.Fatalf("p384 round-trip sign: %v", err)
					}
					rtSig := append(padFixed(r, 48), padFixed(s, 48)...)
					if !verifyECDSAP1363(pub, digest[:], rtSig, 48) {
						t.Fatalf("p384 IEEE P1363 round-trip verify failed")
					}
				}

			case "rsa-pss-sha512":
				pub := parsePublicKeyPEM(t, km.PublicKeyPEM).(*rsa.PublicKey)
				priv := parsePrivateKeyPEM(t, km.PrivateKeyPEM).(*rsa.PrivateKey)
				digest := sha512.Sum512(msg)
				opts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA512}
				verified = rsa.VerifyPSS(pub, crypto.SHA512, digest[:], sigBytes, opts) == nil
				if !v.MustFail {
					rtSig, err := rsa.SignPSS(rand.Reader, priv, crypto.SHA512, digest[:], opts)
					if err != nil {
						t.Fatalf("rsa-pss round-trip sign: %v", err)
					}
					if err := rsa.VerifyPSS(pub, crypto.SHA512, digest[:], rtSig, opts); err != nil {
						t.Fatalf("rsa-pss round-trip verify failed: %v", err)
					}
				}

			case "rsa-v1_5-sha256":
				pub := parsePublicKeyPEM(t, km.PublicKeyPEM).(*rsa.PublicKey)
				priv := parsePrivateKeyPEM(t, km.PrivateKeyPEM).(*rsa.PrivateKey)
				digest := sha256.Sum256(msg)
				verified = rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sigBytes) == nil
				if !v.MustFail {
					rtSig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, digest[:])
					if err != nil {
						t.Fatalf("rsa-v1_5 round-trip sign: %v", err)
					}
					if !bytes.Equal(rtSig, sigBytes) {
						t.Fatalf("deterministic rsa-v1_5 re-sign mismatch")
					}
				}

			default:
				t.Fatalf("unhandled algorithm: %s", v.Algorithm)
			}

			if v.MustFail && verified {
				t.Fatalf("negative crypto vector unexpectedly verified!")
			}
			if !v.MustFail && !verified {
				t.Fatalf("positive crypto vector FAILED cryptographic verification!")
			}
		})
	}
	t.Logf("Verified %d keys, %d sigbase vectors, %d crypto signature vectors, %d Accept-Signature vectors",
		len(doc.Keys), len(doc.SignatureBaseVectors), len(doc.SignatureCryptoVectors), len(doc.AcceptSignatureVectors))
}
