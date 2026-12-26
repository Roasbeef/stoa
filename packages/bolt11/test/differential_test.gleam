//// Invoices from lnd's zpay32, and signed invoices that zpay32 will not
//// make (see vectors/SOURCES.txt). Stoa wrote neither the encoder nor the
//// signer, so these tests compare the two implementations.

import bolt11.{
  type Network, Hashed, Hop, Inline, Mainnet, PublicKeyHash, Regtest, ScriptHash,
  Signet, Testnet, Witness,
}
import bolt11/features
import bolt11/msat
import bolt11/payment_hash
import bolt11_support as support
import gleam/dynamic/decode
import gleam/int
import gleam/list
import gleam/option.{None, Some}
import gleam/result
import gleam/string
import stoa_secret

/// An invoice and everything that was given to lnd's encoder.
type Made {
  Made(
    name: String,
    invoice: String,
    network: String,
    msat: String,
    timestamp: Int,
    expiry: Int,
    cltv: Int,
    hash: BitArray,
    secret: BitArray,
    description: String,
    description_hash: BitArray,
    metadata: BitArray,
    payee: BitArray,
    features: List(Int),
    fallbacks: List(bolt11.Fallback),
    routes: List(List(bolt11.Hop)),
  )
}

fn made() -> List(Made) {
  let hop = {
    use node <- decode.field("node", support.hex())
    use scid <- decode.field("scid", decode.string)
    use base <- decode.field("base", decode.int)
    use rate <- decode.field("rate", decode.int)
    use cltv <- decode.field("cltv", decode.int)
    decode.success(Hop(node, number(scid), base, rate, cltv))
  }
  let fallback = {
    use kind <- decode.field("kind", decode.string)
    use program <- decode.field("hex", support.hex())
    case kind {
      "p2pkh" -> decode.success(PublicKeyHash(program))
      "p2sh" -> decode.success(ScriptHash(program))
      "p2wpkh" | "p2wsh" -> decode.success(Witness(0, program))
      "p2tr" -> decode.success(Witness(1, program))
      _ -> decode.failure(ScriptHash(<<>>), "a known address")
    }
  }
  let one = {
    use name <- decode.field("name", decode.string)
    use invoice <- decode.field("invoice", decode.string)
    use network <- decode.field("network", decode.string)
    use msat <- decode.field("msat", decode.string)
    use timestamp <- decode.field("timestamp", decode.int)
    use expiry <- decode.field("expiry_seconds", decode.int)
    use cltv <- decode.field("final_cltv", decode.int)
    use hash <- decode.field("payment_hash", support.hex())
    use secret <- decode.field("payment_secret", support.hex())
    use description <- decode.field("description", decode.string)
    use described <- decode.field("description_hash", support.hex())
    use metadata <- decode.field("metadata", support.hex())
    use payee <- decode.field("payee", support.hex())
    use features <- decode.field("features", decode.list(decode.int))
    use fallbacks <- decode.field("fallbacks", decode.list(fallback))
    use routes <- decode.field("routes", decode.list(decode.list(hop)))
    decode.success(Made(
      name:,
      invoice:,
      network:,
      msat:,
      timestamp:,
      expiry:,
      cltv:,
      hash:,
      secret:,
      description:,
      description_hash: described,
      metadata:,
      payee:,
      features:,
      fallbacks:,
      routes:,
    ))
  }
  support.vectors("test/vectors/lnd_invoices.json", decode.list(one))
}

fn number(text: String) -> Int {
  let assert Ok(value) = int.parse(text)
  value
}

fn network(name: String) -> Network {
  case name {
    "mainnet" -> Mainnet
    "testnet" -> Testnet
    "signet" -> Signet
    "regtest" -> Regtest
    _ -> panic as name
  }
}

pub fn every_lnd_invoice_has_the_fields_it_was_made_from_test() {
  let all = made()
  assert list.length(all) == 60
  use want <- list.each(all)
  let name = want.name

  let assert Ok(invoice) = support.read(want.invoice) as name
  assert bolt11.network(invoice) == network(want.network) as name
  let amount = case want.msat {
    "" -> None
    text -> Some(number(text))
  }
  assert option.map(bolt11.amount(invoice), msat.to_int) == amount as name
  assert bolt11.timestamp(invoice) == want.timestamp as name
  assert bolt11.expires_at(invoice) == want.timestamp + want.expiry as name
  assert support.direct(invoice) == #(want.secret, want.cltv, want.routes)
    as name
  assert payment_hash.to_bytes(bolt11.payment_hash(invoice)) == want.hash
    as name
  case bolt11.description(invoice) {
    Inline(text) -> {
      assert bolt11.expose_untrusted(text) == want.description as name
    }
    Hashed(hash) -> {
      assert hash == want.description_hash as name
    }
  }
  let metadata = case want.metadata {
    <<>> -> None
    bytes -> Some(bytes)
  }
  assert option.map(bolt11.metadata(invoice), stoa_secret.expose) == metadata
    as name
  assert features.bits(bolt11.features(invoice)) == want.features as name
  assert bolt11.fallbacks(invoice) == want.fallbacks as name
  assert bolt11.payee(invoice) == want.payee as name
}

/// The list covers each multiplier, so a change to the generator cannot
/// remove one and leave the tests passing.
pub fn the_lnd_invoices_use_every_network_and_multiplier_test() {
  let prefixes =
    list.map(made(), fn(made) { support.raw(made.invoice).0 })
    |> list.unique
  ["lnbc", "lntb", "lntbs", "lnbcrt"]
  |> list.each(fn(network) {
    ["", "1", "1m", "1u", "1n", "10p", "9678785340p", "21000000"]
    |> list.each(fn(amount) {
      assert list.contains(prefixes, network <> amount) as { network <> amount }
    })
  })
}

/// What Stoa says about each crafted invoice, and whether lnd accepts it.
/// Every difference between the two is on this list.
pub fn each_crafted_invoice_has_its_own_result_test() {
  let expected = [
    #("named", "payee", True),
    #("unnamed", "payee", True),
    #("named, high s", "HighS", True),
    #("unnamed, high s", "payee", True),
    #("named, wrong key", "InvalidSignature", False),
    #("named, not a point", "InvalidPayeeKey", False),
    #("two payment secrets", "RepeatedField(PaymentSecretField)", True),
    #("two keys", "RepeatedField(PayeeField)", True),
    #(
      "wrong length key is ignored by lnd",
      "WrongFieldLength(PayeeField)",
      True,
    ),
    #("named, recovery id 0", "payee", True),
    #("named, recovery id 1", "payee", True),
    #("named, recovery id 2", "payee", True),
    #("named, recovery id 3", "payee", True),
    #("named, recovery id 4", "InvalidRecoveryId", True),
    #("named, recovery id 5", "InvalidRecoveryId", True),
    #("unnamed, recovery id 2", "NotRecoverable", False),
    #("unnamed, recovery id 3", "NotRecoverable", False),
    #("unnamed, recovery id 4", "InvalidRecoveryId", False),
    #("unnamed, recovery id 5", "InvalidRecoveryId", False),
    #("blinded", "payee", True),
    #("blinded, named", "payee", True),
    #(
      "blinded, with a payment secret",
      "NotWithBlindedPath(PaymentSecretField)",
      True,
    ),
    #("blinded, with a route", "NotWithBlindedPath(RouteField)", False),
    #("blinded, two paths in one field", "payee", True),
    #("blinded, an extra byte", "WrongFieldLength(BlindedPathField)", True),
    #("blinded, no hops", "EmptyBlindedPath", True),
    #("blinded, data cut short", "WrongFieldLength(BlindedPathField)", True),
    #("blinded, long form of a length", "NotMinimal(BlindedPathField)", False),
    #("blinded, features start with zero", "NotMinimal(BlindedPathField)", True),
    #("blinded, hop not a point", "InvalidBlindedPathKey", False),
    #("blinded, blinding key not a point", "InvalidBlindedPathKey", False),
    #("blinded, limit above all bitcoin", "AmountTooLarge", True),
  ]
  let results = list.map(crafted(), fn(entry) { #(entry.0, entry.2, entry.3) })
  use #(name, result, lnd) <- list.each(expected)
  assert list.contains(results, #(name, result, lnd)) as name
}

/// With the signer's own recovery id the payee is the signer. The other low
/// id gives a different key, and that invoice verifies too: an invoice that
/// does not name its payee cannot show that its recovery id was changed.
pub fn an_unnamed_invoice_with_the_other_recovery_id_has_another_payee_test() {
  let results =
    ["unnamed, recovery id 0", "unnamed, recovery id 1"]
    |> list.map(fn(name) {
      let assert Ok(entry) = list.find(crafted(), fn(entry) { entry.0 == name })
      entry.2
    })
    |> list.sort(string.compare)
  assert results == ["another payee", "payee"]
}

/// Each crafted invoice: its name, its text, Stoa's result, and whether lnd
/// accepts it. The result is an error, "payee" when the payee is the
/// signer, or "another payee".
fn crafted() -> List(#(String, String, String, Bool)) {
  let one = {
    use name <- decode.field("name", decode.string)
    use invoice <- decode.field("invoice", decode.string)
    use payee <- decode.field("payee", support.hex())
    use lnd <- decode.field("lnd_accepts", decode.bool)
    let result =
      support.read(invoice)
      |> result.map(fn(verified) {
        case bolt11.payee(verified) == payee {
          True -> "payee"
          False -> "another payee"
        }
      })
    let result = case result {
      Ok(text) -> text
      Error(text) -> text
    }
    decode.success(#(name, invoice, result, lnd))
  }
  support.vectors("test/vectors/crafted_invoices.json", decode.list(one))
}
