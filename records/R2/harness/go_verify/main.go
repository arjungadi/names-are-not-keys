// sigstore-go, offline against a pinned trusted root.
// usage: go_verify TRUSTED_ROOT BUNDLE SUBJECT_SHA256 SAN ISSUER [OWNER_ID]
package main

import (
	"encoding/hex"
	"fmt"
	"os"

	"github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/fulcio/certificate"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

func main() {
	a := os.Args[1:]
	tr, err := root.NewTrustedRootFromPath(a[0])
	if err != nil { fmt.Println("ERROR", err); os.Exit(3) }
	b, err := bundle.LoadJSONFromPath(a[1])
	if err != nil { fmt.Println("ERROR", err); os.Exit(3) }
	digest, _ := hex.DecodeString(a[2])
	sanM, _ := verify.NewSANMatcher(a[3], "")
	issM, _ := verify.NewIssuerMatcher(a[4], "")
	ext := certificate.Extensions{}
	if len(a) > 5 { ext.SourceRepositoryOwnerIdentifier = a[5] }
	id, err := verify.NewCertificateIdentity(sanM, issM, ext)
	if err != nil { fmt.Println("ERROR", err); os.Exit(3) }
	v, err := verify.NewVerifier(tr, verify.WithSignedCertificateTimestamps(1), verify.WithTransparencyLog(1), verify.WithObserverTimestamps(1))
	if err != nil { fmt.Println("ERROR", err); os.Exit(3) }
	_, err = v.Verify(b, verify.NewPolicy(verify.WithArtifactDigest("sha256", digest), verify.WithCertificateIdentity(id)))
	if err != nil { fmt.Println("REJECT", err); os.Exit(1) }
	fmt.Println("ACCEPT"); os.Exit(0)
}
