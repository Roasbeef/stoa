%% The only Erlang shim in a released Stoa package. It calls OTP's crypto,
%% and stoa_crypto/internal/ffi_crypto.gleam says why each call cannot be
%% made in Gleam.
%%
%% No function here may raise. OTP puts the arguments of a failed crypto
%% call into the exception's stack trace, and a crash report prints them.
%% For example, crypto:mac(hmac, sha256, Key, <<1:3>>) raises badarg with
%% Key in its trace, and crypto:hash_equals/2 does the same with both of
%% its arguments.
%%
%% Gleam's BitArray can hold a number of bits that is not a whole number of
%% bytes, and byte_size/1 rounds that up, so it cannot tell the two apart.
%% is_binary/1 can. Each function checks it first and has a last clause
%% that refuses everything else, so it never fails to match either, which
%% would also put its arguments into a crash report. The try around each
%% call is for an error that the checks do not expect, such as a key that
%% is not on the curve or an OpenSSL without secp256k1.
-module(stoa_crypto_ffi).

-export([sha256/1, hmac_sha256/2, equal/2, verify_secp256k1/3]).

sha256(Data) when is_binary(Data) ->
    try {ok, crypto:hash(sha256, Data)}
    catch _:_ -> {error, nil}
    end;
sha256(_) -> {error, nil}.

hmac_sha256(Key, Data) when is_binary(Key), is_binary(Data) ->
    try {ok, crypto:mac(hmac, sha256, Key, Data)}
    catch _:_ -> {error, nil}
    end;
hmac_sha256(_, _) -> {error, nil}.

%% crypto:hash_equals/2 raises if the lengths differ. A difference in length
%% is not secret here, so it gives false without calling OTP.
equal(A, B) when is_binary(A), is_binary(B), byte_size(A) =:= byte_size(B) ->
    try crypto:hash_equals(A, B) =:= true
    catch _:_ -> false
    end;
equal(_, _) -> false.

%% Digest is the SHA-256 of the message, so OTP is told not to hash it. A
%% point that is not on the curve makes OTP raise badarg instead of
%% returning false.
verify_secp256k1(PublicKey, Digest, Signature)
  when is_binary(PublicKey), is_binary(Digest), is_binary(Signature) ->
    try crypto:verify(ecdsa, sha256, {digest, Digest}, Signature,
                      [PublicKey, secp256k1]) =:= true
    catch _:_ -> false
    end;
verify_secp256k1(_, _, _) -> false.
