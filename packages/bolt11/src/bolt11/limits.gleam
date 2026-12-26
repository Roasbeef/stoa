//// The limits on an invoice, each with its reason.
////
//// `bolt11.parse` checks the length of the text before it reads any of it.
//// The fields are read in one pass, so that length also limits how many
//// fields, routes and hops there can be, and how much work they take. That
//// includes blinded paths, where each key costs a check that it is on the
//// curve: there is room for fewer than 150 keys.

/// The longest invoice text, in bytes. lnd refuses a longer one, so an
/// invoice above this limit could not be used widely. It is also the most
/// digits that a QR code can hold.
pub const max_text_bytes = 7089

/// The most digits in an amount. `msat.max` in pico-bitcoin, the smallest
/// unit, has 20 digits, so an amount with more is always too large. The
/// limit stops a long run of digits from becoming a huge integer.
pub const max_amount_digits = 20

/// The most 5-bit groups in the expiry or the final CLTV delta. Seven
/// groups hold 35 bits, as the timestamp does, or over a thousand years in
/// seconds. No real expiry or delay needs more. lnd allows 64 bits.
pub const max_number_groups = 7

/// The expiry of an invoice that does not give one, in seconds (BOLT 11).
pub const default_expiry_seconds = 3600

/// The final CLTV delta of an invoice that does not give one, in blocks
/// (BOLT 11).
pub const default_final_cltv_delta = 18
