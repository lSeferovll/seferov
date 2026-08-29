// model_sync_guard performs a STRUCTURAL (not semantic) check that the
// DH-term order used to build the X3DH master secret in the Go
// implementation matches the order used in the ProVerif and Tamarin
// models. This catches the specific bug class the prior audit called out:
// a linter that only checks "is this label string present somewhere" can't
// tell A||B||C apart from A||C||B, and would pass either way.
//
// HONEST SCOPE (do not oversell this): this checks that the same-named
// dh1/dh2/dh3 terms appear in the same relative order in x3dh.go's
// canonicalTranscript(LabelX3DHMaster, ...) call and in the models'
// kdf_input3(...) / h(<label, ...>) calls. It does NOT check endianness,
// length-prefix framing details, AAD construction, or HKDF salt/info
// semantics. Real assurance for those requires differential testing (see
// KNOWN_LIMITATIONS.md), not a source-text linter.
package main

import (
	"fmt"
	"os"
	"regexp"
)

func main() {
	goSrc, err := os.ReadFile("x3dh.go")
	must(err)
	pvSrc, err := os.ReadFile("formal/nova_v1_5_3.pv")
	must(err)
	taSrc, err := os.ReadFile("formal/nova_v1_5_3.spthy")
	must(err)

	goOrder := extractOrder(string(goSrc), regexp.MustCompile(`canonicalTranscript\(LabelX3DHMaster,\s*(dh1\s*,\s*dh2\s*,\s*dh3(?:\s*,\s*dh4)?)\)`))
	pvOrder := extractOrder(string(pvSrc), regexp.MustCompile(`kdf_input3\((dh1\s*,\s*dh2\s*,\s*dh3(?:\s*,\s*dh4)?)\)`))
	taOrder := extractOrder(string(taSrc), regexp.MustCompile(`h\(<\'NOVA/[^\']+\',\s*(dh1\s*,\s*dh2\s*,\s*dh3(?:\s*,\s*dh4)?)>\)`))

	if len(goOrder) == 0 || len(pvOrder) == 0 || len(taOrder) == 0 {
		fmt.Fprintln(os.Stderr, "model_sync_guard: FAILED to extract a DH-term order from one or more sources (Go, ProVerif, Tamarin) — treating extraction failure as a guard failure rather than silently passing")
		os.Exit(1)
	}

	fmt.Printf("Go DH order:       %v\n", goOrder)
	fmt.Printf("ProVerif DH order: %v\n", pvOrder)
	fmt.Printf("Tamarin DH order:  %v\n", taOrder)

	// The formal models currently cover the three-DH SPK path only; the Go
	// implementation additionally appends dh4 when an OPK is used. Compare
	// the common modeled prefix rather than treating the intentional OPK
	// extension as a mismatch.
	if len(goOrder) < len(pvOrder) || !sameOrder(goOrder[:len(pvOrder)], pvOrder) {
		fmt.Fprintf(os.Stderr, "model_sync_guard: FAILED — Go/ProVerif modeled DH-term order mismatch: %v vs %v\n", goOrder, pvOrder)
		os.Exit(1)
	}
	if len(goOrder) < len(taOrder) || !sameOrder(goOrder[:len(taOrder)], taOrder) {
		fmt.Fprintf(os.Stderr, "model_sync_guard: FAILED — Go/Tamarin modeled DH-term order mismatch: %v vs %v\n", goOrder, taOrder)
		os.Exit(1)
	}

	fmt.Println("model_sync_guard: PASSED modeled DH-term order check (formal models cover the 3-DH SPK path; OPK adds dh4 in Go)")
}

func sameOrder(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func extractOrder(src string, re *regexp.Regexp) []string {
	m := re.FindStringSubmatch(src)
	if m == nil {
		return nil
	}
	parts := regexp.MustCompile(`\s*,\s*`).Split(m[1], -1)
	for i := range parts {
		parts[i] = regexp.MustCompile(`\s+`).ReplaceAllString(parts[i], "")
	}
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "model_sync_guard:", err)
		os.Exit(1)
	}
}
