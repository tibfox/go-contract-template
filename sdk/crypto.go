package sdk

import "encoding/hex"

// ===================================
// Crypto — pure cryptographic operations run on the host, not in WASM.
// ===================================

// Keccak256 computes the Keccak-256 hash of data via the host runtime.
// Input and output are raw bytes (the host marshalling is hex-encoded for you).
func Keccak256(data []byte) []byte {
	input := hex.EncodeToString(data)
	out := cryptoKeccak256(&input)
	if out == nil {
		return nil
	}
	decoded, _ := hex.DecodeString(*out)
	return decoded
}

// Ecrecover recovers the signer's 20-byte Ethereum address from a hash and
// signature. hash must be 32 bytes; sig must be 65 bytes (r[32] + s[32] + v[1]).
// Returns the recovered address, or an error if recovery fails.
func Ecrecover(hash []byte, sig []byte) ([]byte, error) {
	hashHex := hex.EncodeToString(hash)
	sigHex := hex.EncodeToString(sig)
	out := cryptoEcrecover(&hashHex, &sigHex)
	if out == nil {
		return nil, nil
	}
	return hex.DecodeString(*out)
}

// RlpDecode decodes RLP-encoded data via the host runtime, returning the JSON
// string representation of the decoded items.
func RlpDecode(data []byte) string {
	input := hex.EncodeToString(data)
	out := cryptoRlpDecode(&input)
	if out == nil {
		return ""
	}
	return *out
}

// Sp1VerifyGroth16 verifies an SP1 Groth16 proof on the host. All arguments are
// hex-encoded strings (proof, public inputs, the SP1 vkey hash, the Groth16
// verifying key, and the vk root). Returns true iff the proof verifies.
func Sp1VerifyGroth16(proof, publicInputs, sp1VkeyHash, groth16Vk, vkRoot string) bool {
	out := cryptoSp1VerifyGroth16(&proof, &publicInputs, &sp1VkeyHash, &groth16Vk, &vkRoot)
	return out != nil && *out == "true"
}

// BlsVerifyG1 verifies a BLS12-381 signature in the "minimal-signature-size"
// arrangement used by drand's Quicknet beacon (scheme
// bls-unchained-g1-rfc9380): the signature is a compressed G1 point and the
// public key a compressed G2 point. The signing domain is fixed on the host to
// the RFC 9380 suite BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_ and is not a
// parameter, so a signature cannot be presented together with the domain that
// would make it verify.
//
// All three arguments are hex, without a 0x prefix:
//
//	pubkeyHex — 96-byte compressed G2 point (192 hex chars)
//	msgHex    — the message as signed
//	sigHex    — 48-byte compressed G1 point (96 hex chars)
//
// Returns true only when the signature verifies. A malformed input (wrong
// length, non-canonical encoding, a point off the curve or outside the
// prime-order subgroup, or the identity point) is a host error, which aborts
// the call rather than returning false.
//
// For a drand round the message is SHA-256 of the round number as 8
// big-endian bytes — an unchained beacon signs the round alone, which is what
// lets a contract check any round on its own. Compute that digest in your own
// contract and pass it here; this package stays free of hash dependencies so
// that every contract repo's vendored copy is identical and minimal.
//
// AVAILABLE FROM CONSENSUS 0.21.0. Below that the host does not offer the
// function and a contract importing it cannot be instantiated at all — see
// the note on cryptoBlsVerifyG1 in sdk_stub.go.
func BlsVerifyG1(pubkeyHex, msgHex, sigHex string) bool {
	out := cryptoBlsVerifyG1(&pubkeyHex, &msgHex, &sigHex)
	return out != nil && *out == "true"
}
