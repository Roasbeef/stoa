// Command bolt11 makes the BOLT11 vectors that Stoa did not write itself.
//
// It writes four files to the directory given as its only argument:
//
//   - lnd_invoices.json: invoices that lnd's zpay32 made, with every field
//     that went into them.
//   - lnd_blinded_invoices.json: invoices with blinded paths (bLIP-39), also
//     from zpay32, with every field of each path.
//   - crafted_invoices.json: signed invoices that zpay32 will not make. They
//     are encoded by the small encoder below, and each records whether
//     zpay32 accepts it.
//   - recovery.json: public-key recovery results from decred's secp256k1,
//     with the two high recovery ids and inputs that must be refused.
//
// Every key, hash and secret comes from a fixed string, so the output is the
// same on every run. Nothing here holds money. See run.sh for how to run it.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/bech32"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	secp "github.com/decred/dcrd/dcrec/secp256k1/v4"
	sphinx "github.com/lightningnetwork/lightning-onion"
	"github.com/lightningnetwork/lnd/lnwire"
	"github.com/lightningnetwork/lnd/zpay32"
)

// seed returns 32 fixed bytes for a label.
func seed(label string) [32]byte {
	return sha256.Sum256([]byte("stoa bolt11 vectors: " + label))
}

var (
	nodeSeed        = seed("node")
	nodeKey, nodeID = btcec.PrivKeyFromBytes(nodeSeed[:])
	nodeHex         = hex.EncodeToString(nodeID.SerializeCompressed())
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func write(dir, name string, value any) {
	data, err := json.MarshalIndent(value, "", " ")
	check(err)
	check(os.WriteFile(filepath.Join(dir, name), append(data, '\n'), 0o644))
}

func main() {
	if len(os.Args) != 2 {
		panic("usage: bolt11 <output directory>")
	}
	dir := os.Args[1]
	write(dir, "lnd_invoices.json", lndInvoices())
	write(dir, "lnd_blinded_invoices.json", blindedInvoices())
	write(dir, "crafted_invoices.json", craftedInvoices())
	write(dir, "recovery.json", recoveryVectors())
}

// --- invoices from zpay32 ---------------------------------------------------

type hopJSON struct {
	Node    string `json:"node"`
	Scid    string `json:"scid"`
	Base    uint32 `json:"base"`
	Rate    uint32 `json:"rate"`
	CltvInc uint16 `json:"cltv"`
}

type fallbackJSON struct {
	Kind string `json:"kind"`
	Hex  string `json:"hex"`
}

type invoiceJSON struct {
	Name            string         `json:"name"`
	Invoice         string         `json:"invoice"`
	Network         string         `json:"network"`
	Msat            string         `json:"msat"`
	Timestamp       int64          `json:"timestamp"`
	ExpirySeconds   int64          `json:"expiry_seconds"`
	FinalCltv       uint64         `json:"final_cltv"`
	PaymentHash     string         `json:"payment_hash"`
	PaymentSecret   string         `json:"payment_secret"`
	Description     string         `json:"description"`
	DescriptionHash string         `json:"description_hash"`
	Metadata        string         `json:"metadata"`
	Payee           string         `json:"payee"`
	Named           bool           `json:"named"`
	Features        []int          `json:"features"`
	Fallbacks       []fallbackJSON `json:"fallbacks"`
	Routes          [][]hopJSON    `json:"routes"`
}

var networks = []struct {
	name   string
	params *chaincfg.Params
}{
	{"mainnet", &chaincfg.MainNetParams},
	{"testnet", &chaincfg.TestNet3Params},
	{"signet", &chaincfg.SigNetParams},
	{"regtest", &chaincfg.RegressionNetParams},
}

func lndInvoices() []invoiceJSON {
	var out []invoiceJSON

	// Each network, with one amount for each multiplier lnd chooses, and
	// the smallest and largest amounts. Zero means no amount.
	amounts := []uint64{
		0, 1, 10, 100, 123, 1000, 100_000, 100_000_000,
		250_000_000, 100_000_000_000, 967_878_534,
		2_100_000_000_000_000_000,
	}
	for n, network := range networks {
		for i, amount := range amounts {
			name := fmt.Sprintf("%s amount %d", network.name, amount)
			v := invoiceJSON{
				Name:          name,
				Network:       network.name,
				Timestamp:     1_700_000_000 + int64(i),
				ExpirySeconds: 3600,
				FinalCltv:     18,
				Description:   "amount",
				Named:         (n+i)%2 == 0,
			}
			out = append(out, build(v, network.params, amount))
		}
	}

	// Every tagged field, with and without an n field.
	hop := func(i int) hopJSON {
		key := seed(fmt.Sprintf("hop %d", i))
		_, pub := btcec.PrivKeyFromBytes(key[:])
		return hopJSON{
			Node:    hex.EncodeToString(pub.SerializeCompressed()),
			Scid:    fmt.Sprint(uint64(18_000_000_000_000_000_000) + uint64(i)),
			Base:    4_000_000_000 + uint32(i),
			Rate:    3_000_000_000 + uint32(i),
			CltvInc: 65_000 + uint16(i),
		}
	}
	hash20, hash32 := seed("hash20"), seed("hash32")
	described := sha256.Sum256([]byte("a description kept elsewhere"))
	for _, named := range []bool{true, false} {
		full := invoiceJSON{
			Timestamp:     34_359_738_367,
			ExpirySeconds: 604_800,
			FinalCltv:     4_000_000_000,
			Description:   "Zwei Kaffee, 日本語 and \U0001F980",
			Metadata:      "01fafaf0",
			Named:         named,
			Features:      []int{8, 14, 17, 48, 99},
			Routes: [][]hopJSON{
				{hop(1)}, {hop(2), hop(3), hop(4)},
			},
		}
		for i, kind := range []string{"p2pkh", "p2sh", "p2wpkh", "p2wsh", "p2tr"} {
			v := full
			program := hash20[:20]
			if i >= 3 {
				program = hash32[:]
			}
			v.Name = fmt.Sprintf("every field, %s, named %t", kind, named)
			v.Network = "mainnet"
			v.Fallbacks = []fallbackJSON{{kind, hex.EncodeToString(program)}}
			out = append(out, build(v, &chaincfg.MainNetParams, 5_000_000))
		}

		out = append(out, build(invoiceJSON{
			Name:            fmt.Sprintf("description hash, named %t", named),
			Network:         "regtest",
			Timestamp:       0,
			ExpirySeconds:   1,
			FinalCltv:       1,
			DescriptionHash: hex.EncodeToString(described[:]),
			Named:           named,
		}, &chaincfg.RegressionNetParams, 1))
	}

	return out
}

func build(v invoiceJSON, params *chaincfg.Params, msat uint64) invoiceJSON {
	paymentHash := sha256.Sum256([]byte("preimage " + v.Name))
	secret := sha256.Sum256([]byte("secret " + v.Name))
	options := []func(*zpay32.Invoice){
		zpay32.PaymentAddr(secret),
		zpay32.Expiry(time.Duration(v.ExpirySeconds) * time.Second),
		zpay32.CLTVExpiry(v.FinalCltv),
	}
	if msat != 0 {
		v.Msat = fmt.Sprint(msat)
		options = append(options, zpay32.Amount(lnwire.MilliSatoshi(msat)))
	}
	if v.DescriptionHash != "" {
		var hash [32]byte
		raw, err := hex.DecodeString(v.DescriptionHash)
		check(err)
		copy(hash[:], raw)
		options = append(options, zpay32.DescriptionHash(hash))
	} else {
		options = append(options, zpay32.Description(v.Description))
	}
	if v.Named {
		options = append(options, zpay32.Destination(nodeID))
	}
	if v.Metadata != "" {
		raw, err := hex.DecodeString(v.Metadata)
		check(err)
		options = append(options, zpay32.Metadata(raw))
	}

	// zpay32 requires var_onion and payment_secret in every invoice.
	if v.Features == nil {
		v.Features = []int{8, 14}
	}
	raw := lnwire.NewRawFeatureVector()
	for _, bit := range v.Features {
		raw.Set(lnwire.FeatureBit(bit))
	}
	options = append(options, zpay32.Features(
		lnwire.NewFeatureVector(raw, lnwire.Features),
	))

	for _, fallback := range v.Fallbacks {
		options = append(options, zpay32.FallbackAddr(
			address(fallback, params),
		))
	}
	for _, route := range v.Routes {
		var hints []zpay32.HopHint
		for _, hop := range route {
			rawKey, err := hex.DecodeString(hop.Node)
			check(err)
			key, err := btcec.ParsePubKey(rawKey)
			check(err)
			var scid uint64
			_, err = fmt.Sscan(hop.Scid, &scid)
			check(err)
			hints = append(hints, zpay32.HopHint{
				NodeID:                    key,
				ChannelID:                 scid,
				FeeBaseMSat:               hop.Base,
				FeeProportionalMillionths: hop.Rate,
				CLTVExpiryDelta:           hop.CltvInc,
			})
		}
		options = append(options, zpay32.RouteHint(hints))
	}

	invoice, err := zpay32.NewInvoice(
		params, paymentHash, time.Unix(v.Timestamp, 0), options...,
	)
	check(err)
	text, err := invoice.Encode(zpay32.MessageSigner{
		SignCompact: func(msg []byte) ([]byte, error) {
			return ecdsa.SignCompact(nodeKey, chainhash.HashB(msg), true), nil
		},
	})
	check(err)

	v.Invoice = text
	v.PaymentHash = hex.EncodeToString(paymentHash[:])
	v.PaymentSecret = hex.EncodeToString(secret[:])
	v.Payee = nodeHex
	if v.Fallbacks == nil {
		v.Fallbacks = []fallbackJSON{}
	}
	if v.Routes == nil {
		v.Routes = [][]hopJSON{}
	}

	return v
}

// --- blinded invoices from zpay32 ---------------------------------------------

type blindedHopJSON struct {
	Node string `json:"node"`
	Data string `json:"data"`
}

// pathJSON has the 64-bit limits as text, because a JSON number may not hold
// one exactly.
type pathJSON struct {
	Base     uint32           `json:"base"`
	Rate     uint32           `json:"rate"`
	Cltv     uint16           `json:"cltv"`
	Min      string           `json:"min"`
	Max      string           `json:"max"`
	Features []int            `json:"features"`
	Point    string           `json:"point"`
	Hops     []blindedHopJSON `json:"hops"`
}

type blindedJSON struct {
	Name     string     `json:"name"`
	Invoice  string     `json:"invoice"`
	Payee    string     `json:"payee"`
	Features []int      `json:"features"`
	Paths    []pathJSON `json:"paths"`
}

func pointOf(label string) string {
	key := seed(label)
	_, pub := btcec.PrivKeyFromBytes(key[:])

	return hex.EncodeToString(pub.SerializeCompressed())
}

// path makes a path with a hop for each size of encrypted data.
func path(label string, features []int, min, max uint64, sizes ...int) pathJSON {
	p := pathJSON{
		Base:     4_000_000_000,
		Rate:     3_000_000_000,
		Cltv:     65_000,
		Min:      fmt.Sprint(min),
		Max:      fmt.Sprint(max),
		Features: features,
		Point:    pointOf(label + " point"),
	}
	for i, size := range sizes {
		data := make([]byte, 0, size+32)
		for block := 0; len(data) < size; block++ {
			data = append(data, seedSlice(
				fmt.Sprintf("%s data %d %d", label, i, block),
			)...)
		}
		p.Hops = append(p.Hops, blindedHopJSON{
			Node: pointOf(fmt.Sprintf("%s hop %d", label, i)),
			Data: hex.EncodeToString(data[:size]),
		})
	}

	return p
}

func blindedInvoices() []blindedJSON {
	const all = 2_100_000_000_000_000_000
	none := []int{}

	return []blindedJSON{
		blinded("one hop", none, path("a", none, 0, all, 44)),
		blinded("two hops, padded alike", none,
			path("b", none, 1, 5_000_000, 44, 44)),
		blinded("seven hops, the most lnd writes", none,
			path("c", none, 1, 2, 40, 40, 40, 40, 40, 40, 40)),
		blinded("three paths and the feature bit",
			[]int{8, 25, 262},
			path("d", []int{0, 9, 16}, 1000, 2000, 30, 44),
			path("e", []int{7}, 0, 0, 30, 30, 44),
			path("f", []int{8}, 2000, 1000, 44)),
		blinded("no data, and a length of 252", none,
			path("g", none, 0, 1, 0, 252)),
		blinded("a length of 253", none, path("h", none, 0, 1, 253)),
		blinded("the longest data that lnd writes", none,
			path("i", none, 0, 1, 535)),
	}
}

func featureVector(bits []int) *lnwire.FeatureVector {
	raw := lnwire.NewRawFeatureVector()
	for _, bit := range bits {
		raw.Set(lnwire.FeatureBit(bit))
	}

	return lnwire.NewFeatureVector(raw, lnwire.Features)
}

func publicKey(text string) *btcec.PublicKey {
	raw, err := hex.DecodeString(text)
	check(err)
	key, err := btcec.ParsePubKey(raw)
	check(err)

	return key
}

func number(text string) uint64 {
	var value uint64
	_, err := fmt.Sscan(text, &value)
	check(err)

	return value
}

func lndPath(p pathJSON) *zpay32.BlindedPaymentPath {
	out := &zpay32.BlindedPaymentPath{
		FeeBaseMsat:                 p.Base,
		FeeRate:                     p.Rate,
		CltvExpiryDelta:             p.Cltv,
		HTLCMinMsat:                 number(p.Min),
		HTLCMaxMsat:                 number(p.Max),
		Features:                    featureVector(p.Features),
		FirstEphemeralBlindingPoint: publicKey(p.Point),
	}
	for _, hop := range p.Hops {
		data, err := hex.DecodeString(hop.Data)
		check(err)
		out.Hops = append(out.Hops, &sphinx.BlindedHopInfo{
			BlindedNodePub: publicKey(hop.Node),
			CipherText:     data,
		})
	}

	return out
}

// blinded makes an invoice as lnd's addinvoice does: with no payment secret
// and no destination, and with a final CLTV delta that nobody may use.
func blinded(name string, features []int, paths ...pathJSON) blindedJSON {
	options := []func(*zpay32.Invoice){
		zpay32.Amount(5_000_000),
		zpay32.Description("blinded"),
		zpay32.CLTVExpiry(80),
		zpay32.Features(featureVector(features)),
	}
	for _, p := range paths {
		options = append(options, zpay32.WithBlindedPaymentPath(lndPath(p)))
	}
	invoice, err := zpay32.NewInvoice(
		&chaincfg.MainNetParams, sha256.Sum256([]byte("preimage "+name)),
		time.Unix(1_700_000_000, 0), options...,
	)
	check(err)
	text, err := invoice.Encode(zpay32.MessageSigner{
		SignCompact: func(msg []byte) ([]byte, error) {
			return ecdsa.SignCompact(nodeKey, chainhash.HashB(msg), true), nil
		},
	})
	check(err)

	return blindedJSON{name, text, nodeHex, features, paths}
}

func address(f fallbackJSON, params *chaincfg.Params) btcutil.Address {
	program, err := hex.DecodeString(f.Hex)
	check(err)
	var addr btcutil.Address
	switch f.Kind {
	case "p2pkh":
		addr, err = btcutil.NewAddressPubKeyHash(program, params)
	case "p2sh":
		addr, err = btcutil.NewAddressScriptHashFromHash(program, params)
	case "p2wpkh":
		addr, err = btcutil.NewAddressWitnessPubKeyHash(program, params)
	case "p2wsh":
		addr, err = btcutil.NewAddressWitnessScriptHash(program, params)
	case "p2tr":
		addr, err = btcutil.NewAddressTaproot(program, params)
	default:
		panic(f.Kind)
	}
	check(err)

	return addr
}

// --- invoices that zpay32 will not make ---------------------------------------

type craftedJSON struct {
	Name       string `json:"name"`
	Invoice    string `json:"invoice"`
	Payee      string `json:"payee"`
	LndAccepts bool   `json:"lnd_accepts"`
}

// field is one tagged field, with its tag as a bech32 group.
type field struct {
	tag  byte
	data []byte
}

func groups(b []byte) []byte {
	out, err := bech32.ConvertBits(b, 8, 5, true)
	check(err)
	return out
}

// signature changes the signature that the node made.
type signature func(r, s *big.Int, id byte) (*big.Int, *big.Int, byte)

func craft(name string, change signature, fields ...field) craftedJSON {
	hrp := "lnbc20m"
	data := make([]byte, 0, 1024)
	timestamp := uint64(1_700_000_000)
	for shift := 30; shift >= 0; shift -= 5 {
		data = append(data, byte(timestamp>>shift)&31)
	}
	for _, f := range fields {
		data = append(data, f.tag, byte(len(f.data)>>5), byte(len(f.data)&31))
		data = append(data, f.data...)
	}

	body, err := bech32.ConvertBits(data, 5, 8, true)
	check(err)
	digest := chainhash.HashB(append([]byte(hrp), body...))
	compact := ecdsa.SignCompact(nodeKey, digest, true)
	r := new(big.Int).SetBytes(compact[1:33])
	s := new(big.Int).SetBytes(compact[33:])
	r, s, id := change(r, s, compact[0]-31)

	raw := make([]byte, 65)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:64])
	raw[64] = id
	text, err := bech32.Encode(hrp, append(data, groups(raw)...))
	check(err)

	// lnd's decoder takes the text with no limit of 90 characters.
	_, err = zpay32.Decode(text, &chaincfg.MainNetParams)

	return craftedJSON{name, text, nodeHex, err == nil}
}

func craftedInvoices() []craftedJSON {
	hash, secret := seed("payment hash"), seed("payment secret")
	otherSeed := seed("other node")
	_, other := btcec.PrivKeyFromBytes(otherSeed[:])

	p := field{1, groups(hash[:])}
	s := field{16, groups(secret[:])}
	d := field{13, groups([]byte("crafted"))}
	n := field{19, groups(nodeID.SerializeCompressed())}
	features := field{5, []byte{16, 8, 0}}

	same := func(r, s *big.Int, id byte) (*big.Int, *big.Int, byte) {
		return r, s, id
	}
	highS := func(r, s *big.Int, id byte) (*big.Int, *big.Int, byte) {
		return r, new(big.Int).Sub(btcec.S256().N, s), id ^ 1
	}
	withID := func(id byte) signature {
		return func(r, s *big.Int, _ byte) (*big.Int, *big.Int, byte) {
			return r, s, id
		}
	}

	// An x with no point: this is the first such x above the node's key.
	notAPoint := nodeID.SerializeCompressed()
	for {
		notAPoint[32]++
		if _, err := btcec.ParsePubKey(notAPoint); err != nil {
			break
		}
	}

	out := []craftedJSON{
		craft("named", same, p, s, d, n, features),
		craft("unnamed", same, p, s, d, features),
		craft("named, high s", highS, p, s, d, n, features),
		craft("unnamed, high s", highS, p, s, d, features),
		craft("named, wrong key", same, p, s, d, features, field{
			19, groups(other.SerializeCompressed()),
		}),
		craft("named, not a point", same, p, s, d, features, field{
			19, groups(notAPoint),
		}),
		craft("two payment secrets", same, p, s, s, d, n, features),
		craft("two keys", same, p, s, d, n, n, features),
		craft("wrong length key is ignored by lnd", same, p, s, d,
			field{19, n.data[:52]}, features),
	}
	for id := byte(0); id < 6; id++ {
		name := fmt.Sprintf("named, recovery id %d", id)
		out = append(out, craft(name, withID(id), p, s, d, n, features))
		name = fmt.Sprintf("unnamed, recovery id %d", id)
		out = append(out, craft(name, withID(id), p, s, d, features))
	}

	// Blinded paths. The pieces are joined here by hand, so that each
	// invoice has one thing that zpay32's encoder would not write.
	payinfo := func(featureBytes ...byte) []byte {
		b := make([]byte, 26, 128)
		b[25] = 100
		b = append(b, 0, byte(len(featureBytes)))
		b = append(b, featureBytes...)

		return append(b, other.SerializeCompressed()...)
	}
	join := func(parts ...[]byte) []byte {
		var b []byte
		for _, part := range parts {
			b = append(b, part...)
		}

		return b
	}
	hop := join(other.SerializeCompressed(), []byte{2, 0xaa, 0xbb})
	one := join(payinfo(), []byte{1}, hop)
	paths := func(b []byte) field { return field{20, groups(b)} }
	good := paths(one)
	route := field{3, groups(join(other.SerializeCompressed(), make([]byte, 18)))}
	long := join(payinfo(), []byte{1}, other.SerializeCompressed(),
		[]byte{0xfd, 0, 2, 0xaa, 0xbb})
	badHop := join(payinfo(), []byte{1}, notAPoint, []byte{2, 0xaa, 0xbb})
	badBlinding := join(payinfo()[:28], notAPoint, []byte{1}, hop)
	overMax := join(one)
	overMax[18] = 0xff

	return append(out,
		craft("blinded", same, p, d, good),
		craft("blinded, named", same, p, d, n, good),
		craft("blinded, with a payment secret", same, p, s, d, good),
		craft("blinded, with a route", same, p, d, route, good),
		craft("blinded, two paths in one field", same, p, d,
			paths(join(one, one))),
		craft("blinded, an extra byte", same, p, d,
			paths(join(one, []byte{0}))),
		craft("blinded, no hops", same, p, d,
			paths(join(payinfo(), []byte{0}))),
		craft("blinded, data cut short", same, p, d,
			paths(one[:len(one)-1])),
		craft("blinded, long form of a length", same, p, d, paths(long)),
		craft("blinded, features start with zero", same, p, d,
			paths(join(payinfo(0, 1), []byte{1}, hop))),
		craft("blinded, hop not a point", same, p, d, paths(badHop)),
		craft("blinded, blinding key not a point", same, p, d,
			paths(badBlinding)),
		craft("blinded, limit above all bitcoin", same, p, d,
			paths(overMax)),
	)
}

// --- public-key recovery ---------------------------------------------------------

type recoveryJSON struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
	R      string `json:"r"`
	S      string `json:"s"`
	ID     byte   `json:"id"`

	// Key is empty when there is no key to recover.
	Key string `json:"key"`
}

func recovery(name string, digest [32]byte, r, s *big.Int, id byte) recoveryJSON {
	compact := make([]byte, 65)
	compact[0] = 31 + id
	r.FillBytes(compact[1:33])
	s.FillBytes(compact[33:])

	key := ""
	pub, _, err := ecdsa.RecoverCompact(compact, digest[:])
	if err == nil {
		key = hex.EncodeToString(pub.SerializeCompressed())
	}

	return recoveryJSON{
		name, hex.EncodeToString(digest[:]),
		hex.EncodeToString(compact[1:33]),
		hex.EncodeToString(compact[33:]), id, key,
	}
}

func recoveryVectors() []recoveryJSON {
	var out []recoveryJSON
	curve := btcec.S256()
	n, prime := curve.N, curve.P
	one := big.NewInt(1)

	// Real signatures, with every recovery id. Two of them find a key: the
	// signer's and one other.
	for i := 0; i < 16; i++ {
		digest := seed(fmt.Sprintf("digest %d", i))
		raw := seed(fmt.Sprintf("signer %d", i))
		key, _ := btcec.PrivKeyFromBytes(raw[:])
		compact := ecdsa.SignCompact(key, digest[:], true)
		r := new(big.Int).SetBytes(compact[1:33])
		s := new(big.Int).SetBytes(compact[33:])
		for id := byte(0); id < 4; id++ {
			out = append(out, recovery("signature", digest, r, s, id))
		}
		high := new(big.Int).Sub(n, s)
		for id := byte(0); id < 2; id++ {
			out = append(out, recovery("high s", digest, r, high, id))
		}
	}

	// A nonce point with an x from the order up to the prime. Only about
	// one point in 2^128 has one, so the vectors start from the point.
	digest, s := seed("high r"), new(big.Int).SetBytes(seedSlice("s"))
	for i, found := int64(0), 0; found < 8; i++ {
		r := big.NewInt(i + 1)
		x := new(big.Int).Add(r, n)
		if x.Cmp(prime) >= 0 {
			break
		}
		var fx, fy secp.FieldVal
		fx.SetByteSlice(x.Bytes())
		if !secp.DecompressY(&fx, false, &fy) {
			out = append(out, recovery("no such point", digest, r, s, 2))
			continue
		}
		found++
		for id := byte(0); id < 4; id++ {
			out = append(out, recovery("high r", digest, r, s, id))
		}
	}

	// Values at and past the ends of the ranges.
	zero := new(big.Int)
	last := new(big.Int).Sub(n, one)
	overField := new(big.Int).Sub(prime, n)
	for id := byte(0); id < 4; id++ {
		out = append(out,
			recovery("r is zero", digest, zero, s, id),
			recovery("s is zero", digest, one, zero, id),
			recovery("r is the order", digest, n, s, id),
			recovery("s is the order", digest, one, n, id),
			recovery("r is above the order", digest,
				new(big.Int).Add(n, one), s, id),
			recovery("r is the largest", digest, last, s, id),
			recovery("s is the largest", digest, one, last, id),
			recovery("x is the prime", digest, overField, s, id),
		)
	}

	// A digest of zero, one at the order, and the largest.
	var all, order [32]byte
	for i := range all {
		all[i] = 0xff
	}
	n.FillBytes(order[:])
	for id := byte(0); id < 2; id++ {
		out = append(out,
			recovery("digest is zero", [32]byte{}, one, s, id),
			recovery("digest is the order", order, one, s, id),
			recovery("digest is the largest", all, one, s, id),
		)
	}

	out = append(out, infinity()...)

	return out
}

func seedSlice(label string) []byte {
	b := seed(label)
	return b[:]
}

// infinity gives signatures whose recovered key would be the point at
// infinity. With R = k*G, the key is (s*k - e)/r * G, so it is infinity when
// e = s*k. It also gives two whose sums need the special cases of point
// addition: R = G and R = -G.
func infinity() []recoveryJSON {
	var out []recoveryJSON
	n := btcec.S256().N
	s := big.NewInt(12345)
	for _, k := range []int64{1, 2, 7, -1} {
		scalar := new(big.Int).Mod(big.NewInt(k), n)
		x, y := btcec.S256().ScalarBaseMult(scalar.Bytes())
		id := byte(y.Bit(0))
		r := new(big.Int).Mod(x, n)
		e := new(big.Int).Mod(new(big.Int).Mul(s, scalar), n)

		var digest [32]byte
		e.FillBytes(digest[:])
		out = append(out,
			recovery("the key is infinity", digest, r, s, id),
			recovery("the other point", digest, r, s, id^1),
			recovery("the same point, other digest",
				seed("other digest"), r, s, id),
		)
	}

	return out
}
