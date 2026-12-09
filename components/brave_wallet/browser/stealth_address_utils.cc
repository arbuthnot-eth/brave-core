/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "brave/components/brave_wallet/browser/stealth_address_utils.h"

#include <utility>

#include "base/check.h"
#include "base/containers/span.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "brave/components/brave_wallet/common/hash_utils.h"
#include "crypto/random.h"
#include "crypto/secure_util.h"
#include "third_party/abseil-cpp/absl/cleanup/cleanup.h"

#define SECP256K1_BUILD  // This effectively turns off export attributes.
#include "brave/third_party/bitcoin-core/src/src/secp256k1/include/secp256k1.h"

namespace brave_wallet {

namespace {

constexpr size_t kContextRandomizeSize = 32;
constexpr size_t kUncompressedPubkeySize = 65;

const secp256k1_context* GetSecp256k1Ctx() {
  static const secp256k1_context* const kSecp256k1Ctx = [] {
    secp256k1_context* context = secp256k1_context_create(
        SECP256K1_CONTEXT_SIGN | SECP256K1_CONTEXT_VERIFY);
    CHECK(context);

    std::array<uint8_t, kContextRandomizeSize> seed = {};
    absl::Cleanup cleanse_seed = [&seed] { crypto::SecureZeroBuffer(seed); };
    crypto::RandBytes(seed);
    [[maybe_unused]] int result =
        secp256k1_context_randomize(context, seed.data());

    return context;
  }();

  return kSecp256k1Ctx;
}

bool ParseCompressedPubkey(
    const secp256k1_context* ctx,
    base::span<const uint8_t, kStealthPublicKeySize> pubkey_bytes,
    secp256k1_pubkey* out_pubkey) {
  CHECK(out_pubkey);
  if (pubkey_bytes[0] != SECP256K1_TAG_PUBKEY_EVEN &&
      pubkey_bytes[0] != SECP256K1_TAG_PUBKEY_ODD) {
    return false;
  }
  return secp256k1_ec_pubkey_parse(ctx, out_pubkey, pubkey_bytes.data(),
                                   pubkey_bytes.size()) == 1;
}

std::optional<std::array<uint8_t, kStealthPublicKeySize>>
SerializeCompressedPubkey(const secp256k1_context* ctx,
                          const secp256k1_pubkey& pubkey) {
  std::array<uint8_t, kStealthPublicKeySize> out = {};
  size_t out_len = out.size();
  if (secp256k1_ec_pubkey_serialize(ctx, out.data(), &out_len, &pubkey,
                                    SECP256K1_EC_COMPRESSED) != 1 ||
      out_len != out.size()) {
    return std::nullopt;
  }
  return out;
}

std::optional<EthAddress> PubkeyToEthAddress(const secp256k1_context* ctx,
                                             const secp256k1_pubkey& pubkey) {
  std::array<uint8_t, kUncompressedPubkeySize> uncompressed = {};
  size_t uncompressed_len = uncompressed.size();
  if (secp256k1_ec_pubkey_serialize(ctx, uncompressed.data(), &uncompressed_len,
                                    &pubkey, SECP256K1_EC_UNCOMPRESSED) != 1 ||
      uncompressed_len != uncompressed.size() ||
      uncompressed[0] != SECP256K1_TAG_PUBKEY_UNCOMPRESSED) {
    return std::nullopt;
  }

  return EthAddress::FromPublicKey(
      base::span(uncompressed).last<kEthPublicKeyLength>());
}

// Computes h = keccak256(compressed(scalar * pubkey)).
// Caller is responsible for securely zeroing the returned hash if present.
std::optional<KeccakHashArray> ComputeSharedSecretHash(
    const secp256k1_context* ctx,
    base::span<const uint8_t, kStealthPrivateKeySize> scalar,
    const secp256k1_pubkey& pubkey) {
  if (secp256k1_ec_seckey_verify(ctx, scalar.data()) != 1) {
    return std::nullopt;
  }

  secp256k1_pubkey shared_point = pubkey;
  absl::Cleanup cleanse_point = [&shared_point] {
    crypto::SecureZeroBuffer(base::as_writable_byte_span(shared_point.data));
  };
  if (secp256k1_ec_pubkey_tweak_mul(ctx, &shared_point, scalar.data()) != 1) {
    return std::nullopt;
  }

  std::array<uint8_t, kStealthPublicKeySize> shared_secret_compressed = {};
  absl::Cleanup cleanse_secret = [&shared_secret_compressed] {
    crypto::SecureZeroBuffer(shared_secret_compressed);
  };
  size_t shared_secret_len = shared_secret_compressed.size();
  if (secp256k1_ec_pubkey_serialize(ctx, shared_secret_compressed.data(),
                                    &shared_secret_len, &shared_point,
                                    SECP256K1_EC_COMPRESSED) != 1 ||
      shared_secret_len != shared_secret_compressed.size()) {
    return std::nullopt;
  }

  return KeccakHash(shared_secret_compressed);
}

}  // namespace

StealthAddressOutput::StealthAddressOutput(
    EthAddress stealth_address,
    std::array<uint8_t, kStealthPublicKeySize> ephemeral_pubkey,
    uint8_t view_tag)
    : stealth_address(std::move(stealth_address)),
      ephemeral_pubkey(ephemeral_pubkey),
      view_tag(view_tag) {}

StealthAddressOutput::StealthAddressOutput(const StealthAddressOutput& other) =
    default;
StealthAddressOutput& StealthAddressOutput::operator=(
    const StealthAddressOutput& other) = default;
StealthAddressOutput::StealthAddressOutput(StealthAddressOutput&& other) =
    default;
StealthAddressOutput& StealthAddressOutput::operator=(
    StealthAddressOutput&& other) = default;
StealthAddressOutput::~StealthAddressOutput() = default;

std::optional<StealthMetaAddress> ParseStealthMetaAddress(
    std::string_view uri) {
  auto hex_payload = base::RemovePrefix(uri, kEthStealthMetaAddressPrefix);
  if (!hex_payload || hex_payload->size() != kStealthMetaAddressSize * 2) {
    return std::nullopt;
  }

  std::array<uint8_t, kStealthMetaAddressSize> raw_bytes = {};
  if (!base::HexStringToSpan(*hex_payload, raw_bytes)) {
    return std::nullopt;
  }

  const auto [spending_span, viewing_span] =
      base::span(raw_bytes).split_at<kStealthPublicKeySize>();

  const secp256k1_context* ctx = GetSecp256k1Ctx();
  secp256k1_pubkey spending_pubkey;
  secp256k1_pubkey viewing_pubkey;
  if (!ParseCompressedPubkey(ctx, spending_span, &spending_pubkey) ||
      !ParseCompressedPubkey(ctx, viewing_span, &viewing_pubkey)) {
    return std::nullopt;
  }

  StealthMetaAddress meta;
  base::span(meta.spending_pubkey).copy_from(spending_span);
  base::span(meta.viewing_pubkey).copy_from(viewing_span);
  return meta;
}

std::optional<std::string> FormatStealthMetaAddress(
    const StealthMetaAddress& meta) {
  const secp256k1_context* ctx = GetSecp256k1Ctx();
  secp256k1_pubkey spending_pubkey;
  secp256k1_pubkey viewing_pubkey;
  if (!ParseCompressedPubkey(ctx, meta.spending_pubkey, &spending_pubkey) ||
      !ParseCompressedPubkey(ctx, meta.viewing_pubkey, &viewing_pubkey)) {
    return std::nullopt;
  }

  return base::StrCat({kEthStealthMetaAddressPrefix,
                       base::HexEncodeLower(meta.spending_pubkey),
                       base::HexEncodeLower(meta.viewing_pubkey)});
}

std::optional<StealthAddressOutput> GenerateStealthAddress(
    const StealthMetaAddress& meta,
    base::span<const uint8_t, kStealthPrivateKeySize> ephemeral_privkey) {
  const secp256k1_context* ctx = GetSecp256k1Ctx();
  if (secp256k1_ec_seckey_verify(ctx, ephemeral_privkey.data()) != 1) {
    return std::nullopt;
  }

  secp256k1_pubkey spending_pubkey;
  secp256k1_pubkey viewing_pubkey;
  if (!ParseCompressedPubkey(ctx, meta.spending_pubkey, &spending_pubkey) ||
      !ParseCompressedPubkey(ctx, meta.viewing_pubkey, &viewing_pubkey)) {
    return std::nullopt;
  }

  // Derive ephemeral public key: P_ephemeral = ephemeral_privkey * G.
  secp256k1_pubkey ephemeral_pubkey;
  if (secp256k1_ec_pubkey_create(ctx, &ephemeral_pubkey,
                                 ephemeral_privkey.data()) != 1) {
    return std::nullopt;
  }
  auto serialized_ephemeral_pubkey =
      SerializeCompressedPubkey(ctx, ephemeral_pubkey);
  if (!serialized_ephemeral_pubkey) {
    return std::nullopt;
  }

  // Step 1 & 2: S = ephemeral_privkey * viewing_pubkey (compressed 33 bytes),
  // h = keccak256(S), view_tag = h[0].
  auto shared_secret_hash =
      ComputeSharedSecretHash(ctx, ephemeral_privkey, viewing_pubkey);
  if (!shared_secret_hash) {
    return std::nullopt;
  }
  absl::Cleanup cleanse_hash = [&shared_secret_hash] {
    crypto::SecureZeroBuffer(*shared_secret_hash);
  };
  const uint8_t view_tag = (*shared_secret_hash)[0];

  // Step 3: P_stealth = spending_pubkey + h * G.
  secp256k1_pubkey stealth_pubkey = spending_pubkey;
  if (secp256k1_ec_pubkey_tweak_add(ctx, &stealth_pubkey,
                                    shared_secret_hash->data()) != 1) {
    return std::nullopt;
  }

  // Step 4: Derive Ethereum address from uncompressed 64-byte (x || y).
  auto stealth_address = PubkeyToEthAddress(ctx, stealth_pubkey);
  if (!stealth_address) {
    return std::nullopt;
  }

  return StealthAddressOutput(*stealth_address, *serialized_ephemeral_pubkey,
                              view_tag);
}

bool CheckStealthAddress(
    base::span<const uint8_t, kStealthPrivateKeySize> viewing_privkey,
    base::span<const uint8_t, kStealthPublicKeySize> spending_pubkey,
    base::span<const uint8_t, kStealthPublicKeySize> ephemeral_pubkey,
    uint8_t expected_view_tag,
    const EthAddress& expected_stealth_address) {
  const secp256k1_context* ctx = GetSecp256k1Ctx();
  secp256k1_pubkey parsed_ephemeral;
  if (!ParseCompressedPubkey(ctx, ephemeral_pubkey, &parsed_ephemeral)) {
    return false;
  }

  // S = viewing_privkey * ephemeral_pubkey (compressed 33 bytes);
  // h = keccak256(S).
  auto shared_secret_hash =
      ComputeSharedSecretHash(ctx, viewing_privkey, parsed_ephemeral);
  if (!shared_secret_hash) {
    return false;
  }
  absl::Cleanup cleanse_hash = [&shared_secret_hash] {
    crypto::SecureZeroBuffer(*shared_secret_hash);
  };

  // Fast view-tag prefilter: rejects 255/256 non-matching announcements in
  // 1 ECDH multiplication + 1 Keccak-256 hash.
  if ((*shared_secret_hash)[0] != expected_view_tag) {
    return false;
  }

  secp256k1_pubkey stealth_pubkey;
  if (!ParseCompressedPubkey(ctx, spending_pubkey, &stealth_pubkey)) {
    return false;
  }

  // P_stealth = spending_pubkey + h * G.
  if (secp256k1_ec_pubkey_tweak_add(ctx, &stealth_pubkey,
                                    shared_secret_hash->data()) != 1) {
    return false;
  }

  auto derived_address = PubkeyToEthAddress(ctx, stealth_pubkey);
  return derived_address.has_value() &&
         *derived_address == expected_stealth_address;
}

std::optional<std::array<uint8_t, kStealthPrivateKeySize>>
ComputeStealthPrivateKey(
    base::span<const uint8_t, kStealthPrivateKeySize> viewing_privkey,
    base::span<const uint8_t, kStealthPrivateKeySize> spending_privkey,
    base::span<const uint8_t, kStealthPublicKeySize> ephemeral_pubkey) {
  const secp256k1_context* ctx = GetSecp256k1Ctx();
  if (secp256k1_ec_seckey_verify(ctx, spending_privkey.data()) != 1) {
    return std::nullopt;
  }

  secp256k1_pubkey parsed_ephemeral;
  if (!ParseCompressedPubkey(ctx, ephemeral_pubkey, &parsed_ephemeral)) {
    return std::nullopt;
  }

  auto shared_secret_hash =
      ComputeSharedSecretHash(ctx, viewing_privkey, parsed_ephemeral);
  if (!shared_secret_hash) {
    return std::nullopt;
  }
  absl::Cleanup cleanse_hash = [&shared_secret_hash] {
    crypto::SecureZeroBuffer(*shared_secret_hash);
  };

  // The local copy is always zeroed on scope exit (error and success paths).
  // On success the caller receives its own copy, made before the cleanup runs.
  std::array<uint8_t, kStealthPrivateKeySize> stealth_privkey = {};
  absl::Cleanup cleanse_stealth_privkey = [&stealth_privkey] {
    crypto::SecureZeroBuffer(stealth_privkey);
  };
  base::span(stealth_privkey).copy_from(spending_privkey);

  // p_stealth = (spending_privkey + h) mod n.
  if (secp256k1_ec_seckey_tweak_add(ctx, stealth_privkey.data(),
                                    shared_secret_hash->data()) != 1 ||
      secp256k1_ec_seckey_verify(ctx, stealth_privkey.data()) != 1) {
    return std::nullopt;
  }

  return std::optional<std::array<uint8_t, kStealthPrivateKeySize>>(
      stealth_privkey);
}

}  // namespace brave_wallet
