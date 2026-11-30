// Command l402 makes the L402 vectors with Aperture's own l402 and mint
// packages, and lnd's invoice encoder.
//
// It writes its files to the directory given as its only argument. See
// run.sh for how to run it. Every key, preimage and token ID comes from a
// fixed string, so the output is the same on every run. The invoices belong
// to a key that is made here, and nobody can pay them.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/chaincfg/v2"
	"github.com/lightninglabs/aperture/l402"
	"github.com/lightninglabs/aperture/mint"
	"github.com/lightningnetwork/lnd/lntypes"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/zpay32"
	macaroon "gopkg.in/macaroon.v2"
)

// now is the fixed time for every check, in seconds. Invoices start here.
const now = 1_700_000_000

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func seed(label string) [32]byte {
	return sha256.Sum256([]byte("stoa l402 vectors: " + label))
}

// stream is a deterministic source for the random bytes that Aperture draws
// from crypto/rand, so its own code makes the same token IDs every time.
type stream struct{ counter int }

func (s *stream) Read(p []byte) (int, error) {
	for i := range p {
		if i%32 == 0 {
			s.counter++
		}
		block := seed(fmt.Sprintf("random %d", s.counter))
		p[i] = block[i%32]
	}
	return len(p), nil
}

// invoice makes a signed mainnet invoice for a payment hash.
func invoice(hash lntypes.Hash, msat lnwire.MilliSatoshi) string {
	secret := seed("node key")
	key, _ := btcec.PrivKeyFromBytes(secret[:])
	features := lnwire.NewRawFeatureVector(
		lnwire.TLVOnionPayloadRequired, lnwire.PaymentAddrRequired,
	)
	made, err := zpay32.NewInvoice(
		&chaincfg.MainNetParams, hash, time.Unix(now, 0),
		zpay32.Amount(msat),
		zpay32.Description("L402 vector"),
		zpay32.PaymentAddr(seed("payment address")),
		zpay32.Expiry(600*time.Second),
		zpay32.CLTVExpiry(40),
		zpay32.Features(lnwire.NewFeatureVector(
			features, lnwire.Features,
		)),
	)
	check(err)
	text, err := made.Encode(zpay32.MessageSigner{
		SignCompact: func(message []byte) ([]byte, error) {
			digest := sha256.Sum256(message)
			return ecdsa.SignCompact(key, digest[:], true), nil
		},
	})
	check(err)
	return text
}

// store is Aperture's SecretStore in memory. Each key is the hash of the
// whole identifier, as Aperture's own stores have it.
type store struct {
	secrets map[[32]byte][32]byte
	label   string
}

func (s *store) NewSecret(_ context.Context, id [32]byte) ([32]byte, error) {
	s.secrets[id] = seed("root key " + s.label)
	return s.secrets[id], nil
}

func (s *store) GetSecret(_ context.Context, id [32]byte) ([32]byte, error) {
	secret, ok := s.secrets[id]
	if !ok {
		return secret, mint.ErrSecretNotFound
	}
	return secret, nil
}

func (s *store) RevokeSecret(_ context.Context, id [32]byte) error {
	delete(s.secrets, id)
	return nil
}

// challenger gives the mint one fixed invoice for each label.
type challenger struct {
	label string
	hash  lntypes.Hash
	text  string
}

func (c *challenger) NewChallenge(sats int64) (string, lntypes.Hash, error) {
	paid := preimage(c.label)
	c.hash = paid.Hash()
	c.text = invoice(c.hash, lnwire.MilliSatoshi(sats*1000))
	return c.text, c.hash, nil
}

func (c *challenger) Stop() {}

func preimage(label string) lntypes.Preimage {
	return lntypes.Preimage(seed("preimage " + label))
}

// limiter gives each service the same caveats that Aperture's own static
// limiter would.
type limiter struct{ capabilities, timeouts bool }

func (l limiter) ServiceCapabilities(_ context.Context,
	services ...l402.Service) ([]l402.Caveat, error) {

	var caveats []l402.Caveat
	for _, service := range services {
		value := ""
		if l.capabilities {
			value = "query,list"
		}
		caveats = append(
			caveats, l402.NewCapabilitiesCaveat(service.Name, value),
		)
	}
	return caveats, nil
}

func (l limiter) ServiceConstraints(context.Context,
	...l402.Service) ([]l402.Caveat, error) {

	return nil, nil
}

func (l limiter) ServiceTimeouts(_ context.Context,
	services ...l402.Service) ([]l402.Caveat, error) {

	if !l.timeouts {
		return nil, nil
	}
	var caveats []l402.Caveat
	for _, service := range services {
		caveats = append(caveats, l402.NewTimeoutCaveat(
			service.Name, 3600,
			func() time.Time { return time.Unix(now, 0) },
		))
	}
	return caveats, nil
}

type minted struct {
	Name       string `json:"name"`
	RootKey    string `json:"root_key"`
	Identifier string `json:"identifier"`
	Hash       string `json:"payment_hash"`
	TokenID    string `json:"token_id"`
	Preimage   string `json:"preimage"`
	LookupKey  string `json:"lookup_key"`
	Token      string `json:"token"`
	Invoice    string `json:"invoice"`

	// Caveats holds the text of each one, in order.
	Caveats []string `json:"caveats"`

	// Aperture is what Mint.VerifyL402 said for the service "search".
	Aperture bool `json:"aperture_accepts"`

	mac    *macaroon.Macaroon
	paid   lntypes.Preimage
	secret [32]byte
}

// mintToken has Aperture's mint make a token, and then its verifier check it.
func mintToken(name string, l limiter, services ...l402.Service) minted {
	secrets := &store{secrets: make(map[[32]byte][32]byte), label: name}
	asked := &challenger{label: name}
	m := mint.New(&mint.Config{
		Secrets:        secrets,
		Challenger:     asked,
		ServiceLimiter: l,
		Now:            func() time.Time { return time.Unix(now, 0) },
	})
	mac, text, err := m.MintL402(context.Background(), services...)
	check(err)
	id, err := l402.DecodeIdentifier(bytes.NewReader(mac.Id()))
	check(err)
	binary, err := mac.MarshalBinary()
	check(err)
	err = m.VerifyL402(context.Background(), &mint.VerificationParams{
		Macaroon:      mac,
		Preimage:      preimage(name),
		TargetService: "search",
	})

	key := sha256.Sum256(mac.Id())
	secret := secrets.secrets[key]
	paid := preimage(name)
	result := minted{
		Name:       name,
		RootKey:    hex.EncodeToString(secret[:]),
		Identifier: hex.EncodeToString(mac.Id()),
		Hash:       id.PaymentHash.String(),
		TokenID:    id.TokenID.String(),
		Preimage:   paid.String(),
		LookupKey:  hex.EncodeToString(key[:]),
		Token:      base64.StdEncoding.EncodeToString(binary),
		Invoice:    text,
		Caveats:    []string{},
		Aperture:   err == nil,
		mac:        mac,
		paid:       paid,
		secret:     secret,
	}
	for _, caveat := range mac.Caveats() {
		result.Caveats = append(result.Caveats, string(caveat.Id))
	}
	return result
}

func encode(mac *macaroon.Macaroon) []byte {
	binary, err := mac.MarshalBinary()
	check(err)
	return binary
}

// --- challenges ------------------------------------------------------------

var (
	// apertureChallenge is authHeaderRegex from Aperture's
	// l402/client_interceptor.go (MIT). It is not exported. It is the same
	// in v0.4.0, v0.4.2 and 1f2e5a1.
	apertureChallenge = regexp.MustCompile(
		"(LSAT|L402) macaroon=\"(.*?)\", invoice=\"(.*?)\"",
	)

	// lngetChallenge is challengeRegex from lnget's l402/header.go at
	// 0c46ce7 (MIT).
	lngetChallenge = regexp.MustCompile(
		`(?i)(LSAT|L402)\s+macaroon="([^"]+)",\s*invoice="([^"]+)"`,
	)
)

type found struct {
	Token   string `json:"token"`
	Invoice string `json:"invoice"`
}

// apertureReads does what Aperture's client does to find a challenge: the
// first value that matches, then standard base64.
func apertureReads(values []string) *found {
	for _, value := range values {
		matches := apertureChallenge.FindStringSubmatch(value)
		if len(matches) != 4 {
			continue
		}
		if _, err := base64.StdEncoding.DecodeString(matches[2]); err != nil {
			return nil
		}
		return &found{Token: matches[2], Invoice: matches[3]}
	}
	return nil
}

// lngetReads does what lnget's IsL402Challenge and ParseChallenge do. They
// read only the first value, and need a macaroon with an L402 identifier.
func lngetReads(values []string) *found {
	if len(values) == 0 {
		return nil
	}
	lower := strings.ToLower(values[0])
	if !strings.HasPrefix(lower, "l402 ") &&
		!strings.HasPrefix(lower, "lsat ") {

		return nil
	}
	matches := lngetChallenge.FindStringSubmatch(values[0])
	if len(matches) != 4 {
		return nil
	}
	binary, err := base64.StdEncoding.DecodeString(matches[2])
	if err != nil {
		binary, err = base64.RawURLEncoding.DecodeString(matches[2])
	}
	if err != nil {
		return nil
	}
	mac := &macaroon.Macaroon{}
	if err := mac.UnmarshalBinary(binary); err != nil {
		return nil
	}
	if _, err := l402.DecodeIdentifier(
		bytes.NewReader(mac.Id()),
	); err != nil {
		return nil
	}
	return &found{Token: matches[2], Invoice: matches[3]}
}

type challengeVector struct {
	Name     string   `json:"name"`
	Values   []string `json:"values"`
	Aperture *found   `json:"aperture"`
	Lnget    *found   `json:"lnget"`
}

func challenges(first, second minted) []challengeVector {
	t, i := first.Token, first.Invoice
	legacy := fmt.Sprintf(`macaroon="%s", invoice="%s"`, t, i)
	blip := fmt.Sprintf(`version="0", token="%s", invoice="%s"`, t, i)
	url := base64.RawURLEncoding.EncodeToString(encode(first.mac))
	inputs := []struct {
		name   string
		values []string
	}{
		{"aperture sends", []string{"LSAT " + legacy, "L402 " + legacy}},
		{"legacy", []string{"L402 " + legacy}},
		{"blip26", []string{"L402 " + blip}},
		{"both spellings", []string{fmt.Sprintf(
			`L402 %s, version="0", token="%s"`, legacy, t,
		)}},
		{"version first", []string{`L402 version="0", ` + legacy}},
		{"lsat only", []string{"LSAT " + legacy}},
		{"lower case scheme", []string{"l402 " + legacy}},
		{"no space after comma", []string{
			"L402 " + strings.Replace(legacy, ", ", ",", 1),
		}},
		{"two spaces after scheme", []string{"L402  " + legacy}},
		{"spaces around equals", []string{fmt.Sprintf(
			`L402 macaroon = "%s", invoice	=	"%s"`, t, i,
		)}},
		{"unquoted invoice", []string{fmt.Sprintf(
			`L402 macaroon="%s", invoice=%s`, t, i,
		)}},
		{"invoice first", []string{fmt.Sprintf(
			`L402 invoice="%s", macaroon="%s"`, i, t,
		)}},
		{"unknown parameter", []string{
			"L402 " + legacy + `, realm="a, b", x=1`,
		}},
		{"duplicate parameter", []string{fmt.Sprintf(
			`L402 %s, macaroon="%s"`, legacy, second.Token,
		)}},
		{"duplicate in another case", []string{fmt.Sprintf(
			`L402 %s, MACAROON="%s"`, legacy, t,
		)}},
		{"spellings conflict", []string{fmt.Sprintf(
			`L402 %s, token="%s"`, legacy, second.Token,
		)}},
		{"other scheme first", []string{
			`Payment id="x", realm="y"`, "L402 " + legacy,
		}},
		{"other scheme in the same value", []string{
			`Basic realm="x", L402 ` + legacy,
		}},
		{"token68 in the same value", []string{
			"Negotiate YWJj==, L402 " + legacy,
		}},
		{"challenge inside a quoted string", []string{
			`Basic realm="L402 macaroon=", invoice="x"`,
		}},
		{"quoted l402 in another scheme", []string{fmt.Sprintf(
			`Basic realm="\"L402 macaroon=\"%s\", invoice=\"%s\""`,
			t, i,
		)}},
		{"two l402 challenges", []string{
			"L402 " + legacy, "L402 " + legacy,
		}},
		{"schemes conflict", []string{
			"LSAT " + legacy,
			fmt.Sprintf(`L402 macaroon="%s", invoice="%s"`,
				second.Token, second.Invoice),
		}},
		{"url-safe base64", []string{fmt.Sprintf(
			`L402 macaroon="%s", invoice="%s"`, url, i,
		)}},
		{"escaped invoice", []string{fmt.Sprintf(
			`L402 macaroon="%s", invoice="\%s"`, t, i,
		)}},
		{"version 1", []string{`L402 version="1", ` + legacy}},
		{"no invoice", []string{fmt.Sprintf(`L402 macaroon="%s"`, t)}},
		{"text before the scheme", []string{"x L402 " + legacy}},
		{"text after the invoice", []string{"L402 " + legacy + " x"}},
	}

	var vectors []challengeVector
	for _, input := range inputs {
		vectors = append(vectors, challengeVector{
			Name:     input.name,
			Values:   input.values,
			Aperture: apertureReads(input.values),
			Lnget:    lngetReads(input.values),
		})
	}
	return vectors
}

// --- credentials -----------------------------------------------------------

type credentialVector struct {
	Name   string      `json:"name"`
	Fields [][2]string `json:"fields"`

	// Reads is whether l402.FromHeader gives a macaroon and a preimage.
	// Nothing verifies them.
	Reads bool `json:"aperture_reads"`
}

func credentials(first, second minted) []credentialVector {
	t, p := first.Token, first.Preimage

	// lnget adds the preimage to the macaroon, and also sends it in the
	// header. Its SetHeader calls Aperture's, and keeps only one value.
	paid := first.mac.Clone()
	check(l402.AddFirstPartyCaveats(
		paid, l402.NewCaveat(l402.PreimageKey, p),
	))
	lnget := make(http.Header)
	check(l402.SetHeader(&lnget, paid, first.paid))
	lngetValue := "L402" + lnget.Get("Authorization")[4:]

	both := make(http.Header)
	check(l402.SetHeader(&both, first.mac, first.paid))
	paidHex := hex.EncodeToString(encode(paid))
	macHex := hex.EncodeToString(encode(first.mac))

	auth := func(values ...string) [][2]string {
		var fields [][2]string
		for _, value := range values {
			fields = append(fields, [2]string{"Authorization", value})
		}
		return fields
	}
	meta := func(name, value string) [][2]string {
		return [][2]string{{name, value}}
	}
	good := "L402 " + t + ":" + p
	inputs := []struct {
		name   string
		fields [][2]string
	}{
		{"l402", auth(good)},
		{"lnget", auth(lngetValue)},
		{"aperture sends two", auth(both.Values("Authorization")...)},
		{"lsat", auth("LSAT " + t + ":" + p)},
		{"lower case scheme", auth("l402 " + t + ":" + p)},
		{"two spaces", auth("L402  " + t + ":" + p)},
		{"tab after scheme", auth("L402\t" + t + ":" + p)},
		{"upper case preimage", auth("L402 " + t + ":" +
			strings.ToUpper(p))},
		{"short preimage", auth("L402 " + t + ":" + p[:62])},
		{"long preimage", auth(good + "00")},
		{"two tokens", auth("L402 " + t + "," + second.Token + ":" + p)},
		{"no padding", auth("L402 " + strings.TrimRight(t, "=") + ":" +
			p)},
		{"text before", auth("Bearer " + good)},
		{"text after", auth(good + ", Payment x")},
		{"other scheme", auth("Bearer abc")},
		{"two of one scheme", auth(good, good)},
		{"another scheme too", auth(good, "Bearer abc")},
		{"grpc macaroon", meta("Macaroon", paidHex)},
		{"grpc gateway macaroon", meta(
			"Grpc-Metadata-Macaroon", paidHex,
		)},
		{"grpc macaroon without preimage", meta("Macaroon", macHex)},
		{"blip26 token metadata", meta("Token", macHex)},
		{"authorization and macaroon", append(
			auth(good), [2]string{"Macaroon", paidHex},
		)},
		{"authorization and token", append(
			auth(good), [2]string{"Token", macHex},
		)},
		{"empty authorization and macaroon", append(
			auth(""), [2]string{"Macaroon", paidHex},
		)},
		{"nothing", [][2]string{}},
	}

	vectors := []credentialVector{}
	for _, input := range inputs {
		header := make(http.Header)
		for _, field := range input.fields {
			header.Add(field[0], field[1])
		}
		_, _, err := l402.FromHeader(&header)
		vectors = append(vectors, credentialVector{
			Name:   input.name,
			Fields: input.fields,
			Reads:  err == nil,
		})
	}
	return vectors
}

// --- identifiers -----------------------------------------------------------

type identifierVector struct {
	Name  string `json:"name"`
	Bytes string `json:"bytes"`

	// Reads is whether l402.DecodeIdentifier gives an identifier. The
	// other two are what it gives, and are empty if it gives an error.
	Reads   bool   `json:"aperture_reads"`
	Hash    string `json:"payment_hash"`
	TokenID string `json:"token_id"`
}

func identifiers() []identifierVector {
	paid := preimage("identifier")
	valid := l402.EncodeIdentifierBytes(
		paid.Hash(), l402.TokenID(seed("identifier token id")),
	)
	other := bytes.Clone(valid)
	other[1] = 1
	high := bytes.Clone(valid)
	high[0] = 1
	inputs := []struct {
		name  string
		bytes []byte
	}{
		{"valid", valid},
		{"extra byte", append(bytes.Clone(valid), 0)},
		{"missing last byte", valid[:65]},
		{"one byte of the token id", valid[:35]},
		{"no token id", valid[:34]},
		{"part of the hash", valid[:20]},
		{"only a version", valid[:2]},
		{"half a version", valid[:1]},
		{"empty", nil},
		{"version 1", other},
		{"version 256", high},
	}

	var vectors []identifierVector
	for _, input := range inputs {
		vector := identifierVector{
			Name: input.name, Bytes: hex.EncodeToString(input.bytes),
		}
		id, err := l402.DecodeIdentifier(bytes.NewReader(input.bytes))
		if err == nil {
			vector.Reads = true
			vector.Hash = id.PaymentHash.String()
			vector.TokenID = id.TokenID.String()
		}
		vectors = append(vectors, vector)
	}
	return vectors
}

// --- caveats ---------------------------------------------------------------

// decisions holds Aperture's result for every sequence of up to three of
// `Atoms`, after each list in `Prefixes`.
//
// There is one string of hexadecimal digits for each prefix. Its bits are
// in this order: no atoms, then each one, then each pair, then each triple.
// Within a length, the last atom changes fastest. The highest bit of a byte
// comes first. A bit is 1 if Aperture accepted the caveats, and the last
// byte has zeros after its last bit.
type decisions struct {
	Now        int64      `json:"now"`
	Service    string     `json:"service"`
	Capability string     `json:"capability"`
	Preimage   string     `json:"preimage"`
	Other      string     `json:"other_preimage"`
	Atoms      []string   `json:"atoms"`
	Prefixes   [][]string `json:"prefixes"`
	Accepted   []string   `json:"accepted"`
}

// accepts is what Mint.VerifyL402 does with caveats after the signature,
// with Aperture's capabilities satisfier as well. The mint does not use
// that one, so this is stricter than the mint.
func accepts(raw []string) bool {
	var caveats []l402.Caveat
	for _, text := range raw {
		caveat, err := l402.DecodeCaveat(text)
		if err != nil {
			continue
		}
		caveats = append(caveats, caveat)
	}
	err := l402.VerifyCaveats(
		caveats,
		l402.NewServicesSatisfier("search"),
		l402.NewTimeoutSatisfier(
			"search", func() time.Time { return time.Unix(now, 0) },
		),
		l402.NewCapabilitiesSatisfier("search", "query"),
	)
	return err == nil
}

func decide() decisions {
	good, other := preimage("caveat"), preimage("another caveat")
	result := decisions{
		Now:        now,
		Service:    "search",
		Capability: "query",
		Preimage:   good.String(),
		Other:      other.String(),
		Atoms: []string{
			"services=search:0",
			"services=search:0,other:1",
			"services=other:1,search:0",
			"services=other:1",
			"services=search:1",
			"services=search:0,other:2",
			"services=search:0,third:0",
			"services=search:0,query_extra:0",
			"services=search:0,search:1",
			"services=search:256",
			"services=search:00",
			"services=",
			"search_capabilities=query",
			"search_capabilities=query,list",
			"search_capabilities=list",
			"search_capabilities=",
			"other_capabilities=query",
			"other_capabilities=query,list",
			"other_capabilities=",
			"third_capabilities=query",
			"search_valid_until=1700002000",
			"search_valid_until=1700001000",
			"search_valid_until=1700000001",
			"search_valid_until=1700000000",
			"search_valid_until=+1700001000",
			"other_valid_until=1600000000",
			"other_valid_until=1700001000",
			"third_valid_until=1700001000",
			"query_extra_valid_until=1700001000",
			"query_daily_limit=10",
			"query_daily_limit=5",
			"query_daily_limit=4",
			"list_daily_limit=1",
			"list_daily_limit=2",
			"export_daily_limit=1",
			"export_daily_limit=2",
			"query_region=eu",
			"query_region=us",
			"query_unobserved=1",
			"unknown=1",
			"no condition",
			"preimage=" + good.String(),
			"preimage=" + other.String(),
			"preimage=" + strings.ToUpper(good.String()),
		},
		Prefixes: [][]string{
			{},
			{"services=search:0"},
			{"services=search:0,other:1"},
			{"services=search:0,query_extra:0"},
			{
				"services=search:0,other:1",
				"search_capabilities=query,list",
				"search_valid_until=1700002000",
			},
		},
	}

	for _, prefix := range result.Prefixes {
		var packed []byte
		count := 0
		add := func(atoms ...string) {
			if count%8 == 0 {
				packed = append(packed, 0)
			}
			raw := append(append([]string{}, prefix...), atoms...)
			if accepts(raw) {
				packed[len(packed)-1] |= 1 << (7 - count%8)
			}
			count++
		}

		add()
		for _, a := range result.Atoms {
			add(a)
		}
		for _, a := range result.Atoms {
			for _, b := range result.Atoms {
				add(a, b)
			}
		}
		for _, a := range result.Atoms {
			for _, b := range result.Atoms {
				for _, c := range result.Atoms {
					add(a, b, c)
				}
			}
		}
		result.Accepted = append(
			result.Accepted, hex.EncodeToString(packed),
		)
	}
	return result
}

// write encodes a value as JSON without changing <, > or &.
func write(directory, name string, value any) {
	file, err := os.Create(filepath.Join(directory, name))
	check(err)
	encoder := json.NewEncoder(io.Writer(file))
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", " ")
	check(encoder.Encode(value))
	check(file.Close())
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: l402 <output directory>")
		os.Exit(2)
	}
	directory := os.Args[1]

	// Aperture draws its token IDs from this reader.
	rand.Reader = &stream{}

	search := l402.Service{Name: "search", Tier: 0, Price: 21}
	other := l402.Service{Name: "other", Tier: 1, Price: 5}
	tokens := []minted{
		mintToken("one service", limiter{true, true}, search),
		mintToken("two services", limiter{true, true}, search, other),
		mintToken("the other service", limiter{true, true}, other),
		mintToken("no expiry", limiter{true, false}, search),
		mintToken("empty capabilities", limiter{false, true}, search),
		mintToken("no caveats", limiter{true, true}),
	}

	write(directory, "minted.json", tokens)
	write(directory, "challenges.json", challenges(tokens[0], tokens[1]))
	write(directory, "credentials.json", credentials(tokens[0], tokens[1]))
	write(directory, "identifiers.json", identifiers())
	write(directory, "caveat_decisions.json", decide())
}
