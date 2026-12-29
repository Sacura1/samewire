// SPDX-License-Identifier: Apache-2.0

package twin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

// ErrStranger says that the other side's key is none that the cluster names.
var ErrStranger = errors.New("the other side is no worker of this cluster")

// Key is a worker's own. The others know it by its name, which is a digest.
type Key struct {
	Name string
	pair tls.Certificate
}

// ReadKey reads the key kept in a file, or makes one there.
func ReadKey(path string) (Key, error) {
	text, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		text, err = makeKey(path)
	}
	if err != nil {
		return Key{}, err
	}
	block, _ := pem.Decode(text)
	if block == nil {
		return Key{}, fmt.Errorf("%s holds no key", path)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return Key{}, fmt.Errorf("%s: %w", path, err)
	}
	private, is := parsed.(ed25519.PrivateKey)
	if !is {
		return Key{}, fmt.Errorf("%s holds a key of another kind", path)
	}
	// Nobody looks at the certificate but for its key.
	about := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "samewire"},
		NotBefore: time.Unix(0, 0), NotAfter: time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	signed, err := x509.CreateCertificate(rand.Reader, about, about, private.Public(), private)
	if err != nil {
		return Key{}, err
	}
	name, err := nameOf(signed)
	return Key{Name: name, pair: tls.Certificate{Certificate: [][]byte{signed}, PrivateKey: private}}, err
}

func makeKey(path string) ([]byte, error) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	bytes, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		return nil, err
	}
	text := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: bytes})
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	next := path + ".new"
	if err := os.WriteFile(next, text, 0o600); err != nil {
		return nil, err
	}
	return text, os.Rename(next, path)
}

func nameOf(certificate []byte) (string, error) {
	is, err := x509.ParseCertificate(certificate)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(is.RawSubjectPublicKeyInfo)
	return base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// settings has both sides show their keys, and takes the other's when `knows` does.
func (k Key) settings(knows func(name string) bool) *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{k.pair},
		ClientAuth:         tls.RequireAnyClientCert,
		InsecureSkipVerify: true, // no authority signs them: VerifyConnection compares the key itself
		VerifyConnection: func(is tls.ConnectionState) error {
			if len(is.PeerCertificates) == 0 {
				return ErrStranger
			}
			name, err := nameOf(is.PeerCertificates[0].Raw)
			if err != nil {
				return err
			}
			if !knows(name) {
				return ErrStranger
			}
			return nil
		},
	}
}

// Server serves those whose keys `knows` does.
func (k Key) Server(knows func(name string) bool) *grpc.Server {
	return grpc.NewServer(grpc.Creds(credentials.NewTLS(k.settings(knows))),
		grpc.MaxRecvMsgSize(largest), grpc.MaxSendMsgSize(largest),
		grpc.InitialWindowSize(8<<20), grpc.InitialConnWindowSize(16<<20))
}

// Dial connects to the worker at an address when `knows` its key.
func (k Key) Dial(at string, knows func(name string) bool) (*grpc.ClientConn, error) {
	return grpc.NewClient("passthrough:"+at,
		grpc.WithTransportCredentials(credentials.NewTLS(k.settings(knows))),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(largest), grpc.MaxCallSendMsgSize(largest)),
		grpc.WithInitialWindowSize(8<<20), grpc.WithInitialConnWindowSize(16<<20))
}

const of = "samewire-machine"

// For names the machine that a call to another worker is about.
func For(ctx context.Context, machine string) context.Context {
	return metadata.AppendToOutgoingContext(ctx, of, machine)
}

// About is the machine a call that has come is about.
func About(ctx context.Context) string {
	if said := metadata.ValueFromIncomingContext(ctx, of); len(said) == 1 {
		return said[0]
	}
	return ""
}
