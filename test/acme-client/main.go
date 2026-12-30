// Arremon ACME simulation client (RFC 8555).
//
// Obtains certificates from a local ACME CA (e.g. Pebble) over HTTP-01,
// serving challenge tokens through Arremon's acme_challenge_dir webroot.
// Supports ECDSA (P-256/384/521), RSA (2048/4096), Ed25519 and ML-DSA
// (FIPS 204: 44/65/87) CSR key types so the full range of CA-issued
// certificate kinds — including post-quantum — can be tested.
//
// Pebble quirk worked around here: its finalize-order response omits the
// Location header (finalization is asynchronous, response status is
// "processing"), while golang.org/x/crypto/acme's CreateOrderCert needs
// that header to poll the order. The locFixer transport injects it.
package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
)

// locFixer injects a Location header into finalize-order responses that
// lack one (Pebble omits it; RFC 8555 clients must be able to poll the
// order afterwards).
type locFixer struct {
	inner    http.RoundTripper
	orderURL string
}

func (l *locFixer) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := l.inner.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	if res.Header.Get("Location") == "" &&
		strings.Contains(req.URL.Path, "/finalize-order/") &&
		l.orderURL != "" {
		res.Header.Set("Location", l.orderURL)
	}
	return res, nil
}

func generateKey(keyType string) (crypto.Signer, error) {
	switch keyType {
	case "ec256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "ec384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "ec521":
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "rsa2048":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa4096":
		return rsa.GenerateKey(rand.Reader, 4096)
	case "ed25519":
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		return priv, nil
	case "mldsa44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "mldsa65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "mldsa87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	default:
		return nil, fmt.Errorf("unknown key type %q (want ec256|ec384|ec521|rsa2048|rsa4096|ed25519|mldsa44|mldsa65|mldsa87)", keyType)
	}
}

func marshalKeyPEM(k crypto.Signer) ([]byte, string, error) {
	switch v := k.(type) {
	case *ecdsa.PrivateKey:
		b, err := x509.MarshalECPrivateKey(v)
		if err != nil {
			return nil, "", err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b}), "ecdsa", nil
	case *rsa.PrivateKey:
		b, err := x509.MarshalPKCS8PrivateKey(v)
		if err != nil {
			return nil, "", err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), "rsa", nil
	case ed25519.PrivateKey:
		b, err := x509.MarshalPKCS8PrivateKey(v)
		if err != nil {
			return nil, "", err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), "ed25519", nil
	case *mldsa.PrivateKey:
		b, err := x509.MarshalPKCS8PrivateKey(v)
		if err != nil {
			return nil, "", err
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b}), "mldsa", nil
	default:
		return nil, "", fmt.Errorf("unsupported key type %T", k)
	}
}

func keyAlgoName(k crypto.Signer) string {
	switch v := k.(type) {
	case *ecdsa.PrivateKey:
		return fmt.Sprintf("ecdsa P-%d", v.Curve.Params().BitSize)
	case *rsa.PrivateKey:
		return fmt.Sprintf("rsa %d-bit", v.N.BitLen())
	case ed25519.PrivateKey:
		return "ed25519"
	case *mldsa.PrivateKey:
		return "mldsa (FIPS 204)"
	default:
		return fmt.Sprintf("%T", k)
	}
}

func describeCert(der []byte) string {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Sprintf("parse error: %v", err)
	}
	return fmt.Sprintf("subject=%q issuer=%q serial=%s sigalg=%s notbefore=%s notafter=%s",
		c.Subject, c.Issuer, c.SerialNumber.Text(16), c.SignatureAlgorithm,
		c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339))
}

func main() {
	domain := flag.String("domain", "acme.test", "domain to certify")
	san := flag.String("san", "", "comma-separated extra SAN DNS names")
	caURL := flag.String("ca", "https://127.0.0.1:14000/dir", "ACME directory URL")
	challengeDir := flag.String("challenge-dir", "/tmp/acme-challenge", "webroot dir where challenge tokens are written")
	certOut := flag.String("cert", "/tmp/cert.pem", "output certificate chain PEM path")
	keyOut := flag.String("key", "/tmp/key.pem", "output private key PEM path")
	keyType := flag.String("key-type", "ec256", "CSR key type: ec256|ec384|ec521|rsa2048|rsa4096|ed25519|mldsa44|mldsa65|mldsa87")
	rootURL := flag.String("root", "", "optional URL of CA root PEM to verify the chain against (e.g. Pebble mgmt /roots/0)")
	contact := flag.String("contact", "mailto:admin@acme.test", "account contact")
	timeout := flag.Duration("timeout", 90*time.Second, "overall timeout")
	quiet := flag.Bool("q", false, "quiet output")
	flag.Parse()

	logf := func(format string, args ...interface{}) {
		if !*quiet {
			fmt.Printf(format+"\n", args...)
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	certKey, err := generateKey(*keyType)
	if err != nil {
		fmt.Fprintf(os.Stderr, "keygen: %v\n", err)
		os.Exit(1)
	}
	accountKey, err := generateKey("ec256")
	if err != nil {
		fmt.Fprintf(os.Stderr, "account keygen: %v\n", err)
		os.Exit(1)
	}

	fixer := &locFixer{inner: &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // local test CA, self-signed
	}}
	client := &acme.Client{
		DirectoryURL: *caURL,
		Key:          accountKey,
		HTTPClient:   &http.Client{Transport: fixer},
	}

	if _, err := client.Discover(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "discover: %v\n", err)
		os.Exit(1)
	}
	logf("directory discovered: %s", *caURL)

	acct := &acme.Account{Contact: []string{*contact}}
	_, err = client.Register(ctx, acct, acme.AcceptTOS)
	if err != nil {
		// Account may already exist (onlyReturnExisting semantics differ
		// per CA); continue — the order flow will surface real problems.
		logf("register: %v (continuing)", err)
	}

	var identifiers []acme.AuthzID
	identifiers = append(identifiers, acme.AuthzID{Type: "dns", Value: *domain})
	for _, name := range strings.Split(*san, ",") {
		name = strings.TrimSpace(name)
		if name != "" {
			identifiers = append(identifiers, acme.AuthzID{Type: "dns", Value: name})
		}
	}

	order, err := client.AuthorizeOrder(ctx, identifiers)
	if err != nil {
		fmt.Fprintf(os.Stderr, "authorize: %v\n", err)
		os.Exit(1)
	}
	logf("order: %s", order.URI)

	for _, authzURL := range order.AuthzURLs {
		authz, err := client.GetAuthorization(ctx, authzURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "getauth: %v\n", err)
			os.Exit(1)
		}
		if authz.Status != acme.StatusPending {
			logf("authz %s already %s", authz.Identifier.Value, authz.Status)
			continue
		}
		for _, ch := range authz.Challenges {
			if ch.Type != "http-01" {
				continue
			}
			keyAuth, err := client.HTTP01ChallengeResponse(ch.Token)
			if err != nil {
				fmt.Fprintf(os.Stderr, "keyauth: %v\n", err)
				os.Exit(1)
			}
			if err := os.MkdirAll(*challengeDir, 0o755); err != nil {
				fmt.Fprintf(os.Stderr, "mkdir: %v\n", err)
				os.Exit(1)
			}
			tokenPath := path.Join(*challengeDir, ch.Token)
			if err := os.WriteFile(tokenPath, []byte(keyAuth), 0o644); err != nil {
				fmt.Fprintf(os.Stderr, "write challenge: %v\n", err)
				os.Exit(1)
			}
			logf("challenge token %s written to %s", ch.Token, tokenPath)
			if _, err := client.Accept(ctx, ch); err != nil {
				fmt.Fprintf(os.Stderr, "accept: %v\n", err)
				os.Exit(1)
			}
			authz, err = client.WaitAuthorization(ctx, authzURL)
			if err != nil {
				fmt.Fprintf(os.Stderr, "waitauth: %v\n", err)
				os.Exit(1)
			}
			logf("authz %s status: %s", authz.Identifier.Value, authz.Status)
		}
	}

	order, err = client.WaitOrder(ctx, order.URI)
	if err != nil {
		fmt.Fprintf(os.Stderr, "waitorder: %v\n", err)
		os.Exit(1)
	}
	logf("order status: %s", order.Status)
	if order.Status != acme.StatusReady && order.Status != acme.StatusValid {
		fmt.Fprintf(os.Stderr, "order not ready: %s\n", order.Status)
		os.Exit(1)
	}

	// Inject the order URL so CreateOrderCert can poll after finalize
	// (Pebble omits the Location header on the finalize response).
	fixer.orderURL = order.URI

	dnsNames := []string{*domain}
	dnsNames = append(dnsNames, func() []string {
		var out []string
		for _, name := range strings.Split(*san, ",") {
			if name = strings.TrimSpace(name); name != "" {
				out = append(out, name)
			}
		}
		return out
	}()...)
	csrDer, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: *domain},
		DNSNames: dnsNames,
	}, certKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "csr: %v\n", err)
		os.Exit(1)
	}

	chainDer, certURL, err := client.CreateOrderCert(ctx, order.FinalizeURL, csrDer, true)
	if err != nil {
		fmt.Fprintf(os.Stderr, "finalize/fetch: %v\n", err)
		os.Exit(1)
	}
	logf("issued %d certificate(s) (cert url: %s)", len(chainDer), certURL)
	for i, der := range chainDer {
		logf("cert[%d]: %s", i, describeCert(der))
	}

	// Verify chain against the CA root, if a root URL was provided.
	if *rootURL != "" && len(chainDer) > 0 {
		rootPEM, err := fetchURL(*rootURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "fetch root: %v\n", err)
			os.Exit(1)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(rootPEM) {
			fmt.Fprintf(os.Stderr, "root: could not parse PEM from %s\n", *rootURL)
			os.Exit(1)
		}
		intermediates := x509.NewCertPool()
		for _, der := range chainDer[1:] {
			if c, err := x509.ParseCertificate(der); err == nil {
				intermediates.AddCert(c)
			}
		}
		leaf, err := x509.ParseCertificate(chainDer[0])
		if err != nil {
			fmt.Fprintf(os.Stderr, "parse leaf: %v\n", err)
			os.Exit(1)
		}
		_, err = leaf.Verify(x509.VerifyOptions{
			Roots:         roots,
			Intermediates: intermediates,
			DNSName:       *domain,
			CurrentTime:   time.Now(),
		})
		if err != nil {
			fmt.Fprintf(os.Stderr, "verify: %v\n", err)
			os.Exit(1)
		}
		logf("chain verified against CA root (%s)", *rootURL)
	}

	// Write outputs.
	chainPEM := &strings.Builder{}
	for _, der := range chainDer {
		pem.Encode(chainPEM, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	if err := os.WriteFile(*certOut, []byte(chainPEM.String()), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write cert: %v\n", err)
		os.Exit(1)
	}
	keyPEM, algoName, err := marshalKeyPEM(certKey)
	if err != nil {
		fmt.Fprintf(os.Stderr, "marshal key: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*keyOut, keyPEM, 0o600); err != nil {
		fmt.Fprintf(os.Stderr, "write key: %v\n", err)
		os.Exit(1)
	}
	logf("wrote %s and %s (CSR key: %s, account key: ecdsa P-256)", *certOut, *keyOut, algoName)

	// Summary line for scripts.
	leaf, _ := x509.ParseCertificate(chainDer[0])
	serial := "n/a"
	pkAlgo := "n/a"
	if leaf != nil {
		serial = leaf.SerialNumber.Text(16)
		pkAlgo = leaf.PublicKeyAlgorithm.String()
	}
	fmt.Printf("ACME-PASS domain=%s keytype=%s serial=%s pk=%s chain=%d\n",
		*domain, *keyType, serial, pkAlgo, len(chainDer))
}

func fetchURL(url string) ([]byte, error) {
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	c := &http.Client{Transport: tr, Timeout: 15 * time.Second}
	res, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: status %d", url, res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, 1<<20))
}