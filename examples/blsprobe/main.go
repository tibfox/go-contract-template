// blsprobe — the smallest contract that uses crypto.bls_verify_g1, built as its
// own artifact so the template's own contract keeps the import surface every
// live network already has.
//
// Build command: tinygo build -gc=custom -scheduler=none -panic=trap -no-debug -target=wasm-unknown -o artifacts/blsprobe.wasm ./examples/blsprobe
// Docker build command: docker run --rm -v $(pwd):/home/tinygo tinygo/tinygo:0.39.0 tinygo build -gc=custom -scheduler=none -panic=trap -no-debug -target=wasm-unknown -o artifacts/blsprobe.wasm ./examples/blsprobe
//
// WHY IT IS A SEPARATE ARTIFACT: crypto.bls_verify_g1 exists on the host only
// from consensus 0.21.0, and a module that imports a host function the node
// does not have cannot be INSTANTIATED — every entrypoint of that contract
// fails, not only the one that uses BLS. Keeping this out of ./contract means
// the template's demo contract stays deployable on a network below 0.21.0.
// test/bls_probe_test.go runs this artifact and also demonstrates that refusal.
//
// Note that merely vendoring the sdk package costs nothing: TinyGo drops the
// unused //go:wasmimport, so a contract that never calls sdk.BlsVerifyG1 has no
// such import in its wasm.
package main

import (
	_ "contract-template/runtime"

	"strings"

	"contract-template/sdk"
)

func main() {}

// blsprobe verifies one BLS12-381 signature in drand Quicknet's scheme
// (bls-unchained-g1-rfc9380) and returns "true" or "false".
//
// The payload is "<pubkey hex>|<msg hex>|<sig hex>": a compressed G2 public
// key, the message as signed, and a compressed G1 signature. A real randomness
// consumer computes the message itself — for a drand round it is SHA-256 of the
// round number in 8 big-endian bytes — and must do so from a round number it
// trusts, since a signature only proves which message was signed, never which
// round the caller meant.
//
//go:wasmexport blsprobe
func BlsProbe(a *string) *string {
	parts := strings.Split(*a, "|")
	if len(parts) != 3 {
		sdk.Abort("blsprobe: want pubkey|msg|sig")
	}
	out := "false"
	if sdk.BlsVerifyG1(parts[0], parts[1], parts[2]) {
		out = "true"
	}
	return &out
}
