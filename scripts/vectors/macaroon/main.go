// Command macaroon makes the macaroon vectors with gopkg.in/macaroon.v2,
// the library that Aperture, lnget and lnd use.
//
// It writes macaroons.json to the directory given as its only argument. See
// run.sh for how to run it. Every key comes from a fixed string, so the
// output is the same on every run.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	macaroon "gopkg.in/macaroon.v2"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func seed(label string) []byte {
	sum := sha256.Sum256([]byte("stoa macaroon vectors: " + label))
	return sum[:]
}

type vector struct {
	Name       string   `json:"name"`
	Version    int      `json:"version"`
	RootKey    string   `json:"root_key"`
	Location   string   `json:"location"`
	Identifier string   `json:"identifier"`
	Caveats    []string `json:"caveats"`

	// Steps holds the derived key, the signature of the identifier, and the
	// signature after each caveat. They are computed here with crypto/hmac,
	// and the last one is checked against macaroon.v2.
	Steps   []string `json:"steps"`
	Binary  string   `json:"binary"`
	Base64  string   `json:"base64"`
	Base64U string   `json:"base64_url"`

	// ThirdParty says whether the macaroon has a third-party caveat.
	ThirdParty bool `json:"third_party"`
}

func mac(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

func build(name string, version macaroon.Version, key, id []byte,
	location string, caveats ...string) vector {

	m, err := macaroon.New(key, id, location, version)
	check(err)
	derived := mac([]byte("macaroons-key-generator"), key)
	signature := mac(derived, id)
	steps := []string{hex.EncodeToString(derived), hex.EncodeToString(signature)}
	hexed := []string{}
	for _, caveat := range caveats {
		check(m.AddFirstPartyCaveat([]byte(caveat)))
		signature = mac(signature, []byte(caveat))
		steps = append(steps, hex.EncodeToString(signature))
		hexed = append(hexed, hex.EncodeToString([]byte(caveat)))
	}
	if !hmac.Equal(signature, m.Signature()) {
		panic(name + ": the HMAC chain differs from macaroon.v2")
	}
	check(m.Verify(key, func(string) error { return nil }, nil))

	return encode(vector{
		Name: name, Version: int(version), Caveats: hexed, Steps: steps,
		RootKey:    hex.EncodeToString(key),
		Location:   location,
		Identifier: hex.EncodeToString(id),
	}, m)
}

func encode(v vector, m *macaroon.Macaroon) vector {
	raw, err := m.MarshalBinary()
	check(err)
	v.Binary = hex.EncodeToString(raw)
	v.Base64 = base64.StdEncoding.EncodeToString(raw)
	v.Base64U = base64.RawURLEncoding.EncodeToString(raw)

	return v
}

func main() {
	if len(os.Args) != 2 {
		panic("usage: macaroon <output directory>")
	}

	// The identifier that Aperture makes: a version of zero in two bytes,
	// the payment hash, and the token id.
	l402 := append([]byte{0, 0}, append(seed("hash"), seed("token")...)...)
	services := []string{"services=lightning_loop:0", "lightning_loop_capabilities=out,in"}

	many := make([]string, 0, 64)
	for i := 0; i < 64; i++ {
		many = append(many, fmt.Sprintf("caveat_%d=%d", i, i*i))
	}

	vectors := []vector{
		build("aperture", macaroon.V2, seed("root"), l402, "lsat", services...),
		build("aperture without caveats", macaroon.V2, seed("root"), l402, "lsat"),
		build("v2 without a location", macaroon.V2, seed("plain"), []byte("id"), ""),
		build("v2 with many caveats", macaroon.V2, seed("many"), l402, "lsat", many...),
		build("v2 with binary caveats", macaroon.V2, seed("binary"), l402, "lsat", "\x00\xff\n", "", "=="),
		build("v2 with a long field", macaroon.V2, seed("long"), []byte(strings.Repeat("i", 300)), "lsat", strings.Repeat("c", 1024)),
		build("v2 with an empty identifier", macaroon.V2, seed("plain"), []byte{}, "x"),
		build("v2 with an empty key", macaroon.V2, []byte{}, []byte("id"), "x"),
		build("v2 with a key of 31 bytes", macaroon.V2, seed("short")[:31], []byte("id"), "x"),
		build("v2 with a long key", macaroon.V2, []byte(strings.Repeat("k", 200)), []byte("id"), "x", "a=1"),
		build("v1", macaroon.V1, []byte("this is our super secret key; only we should know it"), []byte("we used our secret key"), "http://mybank/"),
		build("v1 with caveats", macaroon.V1, []byte("this is our super secret key; only we should know it"), []byte("we used our secret key"), "http://mybank/", "account = 3735928559", "time < 2020-01-01T00:00", "email = alice@example.org"),
		build("v1 without a location", macaroon.V1, seed("plain"), []byte("id"), "", "a=1"),
		build("v1 with a newline and spaces", macaroon.V1, seed("plain"), []byte("a b\nc"), "x y", "d\ne f"),
		build("v1 with many caveats", macaroon.V1, seed("many"), []byte("many"), "lsat", many...),
	}

	// A fixed random source is not possible through the public API, so the
	// nonce in this caveat changes on every run. It is the only output that
	// does.
	for _, version := range []macaroon.Version{macaroon.V1, macaroon.V2} {
		m, err := macaroon.New([]byte("key"), []byte("id"), "here", version)
		check(err)
		check(m.AddFirstPartyCaveat([]byte("a=1")))
		check(m.AddThirdPartyCaveat([]byte("shared"), []byte("third"), "there"))
		vectors = append(vectors, encode(vector{
			Name:    fmt.Sprintf("v%d with a third-party caveat", version),
			Version: int(version), RootKey: hex.EncodeToString([]byte("key")),
			Location: "here", Identifier: hex.EncodeToString([]byte("id")),
			Caveats: []string{}, Steps: []string{}, ThirdParty: true,
		}, m))
	}

	data, err := json.MarshalIndent(vectors, "", " ")
	check(err)
	path := filepath.Join(os.Args[1], "macaroons.json")
	check(os.WriteFile(path, append(data, '\n'), 0o644))
}
