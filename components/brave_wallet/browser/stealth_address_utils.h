/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#ifndef BRAVE_COMPONENTS_BRAVE_WALLET_BROWSER_STEALTH_ADDRESS_UTILS_H_
#define BRAVE_COMPONENTS_BRAVE_WALLET_BROWSER_STEALTH_ADDRESS_UTILS_H_

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <optional>
#include <string>
#include <string_view>

#include "base/containers/span.h"
#include "brave/components/brave_wallet/common/eth_address.h"

namespace brave_wallet {

// EIP-5564 Scheme ID 1: SECP256k1 with view tags.
inline constexpr uint32_t kEip5564Secp256k1SchemeId = 1;
inline constexpr size_t kStealthPrivateKeySize = 32;
inline constexpr size_t kStealthPublicKeySize = 33;
inline constexpr size_t kStealthMetaAddressSize = kStealthPublicKeySize * 2;
inline constexpr std::string_view kEthStealthMetaAddressPrefix = "st:eth:0x";

// Parsed EIP-5564 stealth meta-address for Scheme ID 1 (secp256k1).
// Holds the recipient's compressed 33-byte spending and viewing public keys.
struct StealthMetaAddress {
  std::array<uint8_t, kStealthPublicKeySize> spending_pubkey = {};
  std::array<uint8_t, kStealthPublicKeySize> viewing_pubkey = {};

  bool operator==(const StealthMetaAddress& other) const = default;
};

// Output of EIP-5564 Scheme ID 1 stealth address generation.
// `stealth_address` is the unlinkable one-time EVM address; `ephemeral_pubkey`
// and `view_tag` are published in the EIP-5564 announcement so the recipient
// can efficiently detect and claim the payment.
struct StealthAddressOutput {
  StealthAddressOutput(
      EthAddress stealth_address,
      std::array<uint8_t, kStealthPublicKeySize> ephemeral_pubkey,
      uint8_t view_tag);
  StealthAddressOutput(const StealthAddressOutput& other);
  StealthAddressOutput& operator=(const StealthAddressOutput& other);
  StealthAddressOutput(StealthAddressOutput&& other);
  StealthAddressOutput& operator=(StealthAddressOutput&& other);
  ~StealthAddressOutput();

  bool operator==(const StealthAddressOutput& other) const = default;

  EthAddress stealth_address;
  std::array<uint8_t, kStealthPublicKeySize> ephemeral_pubkey = {};
  uint8_t view_tag = 0;
};

// Parses and validates an EIP-5564 Ethereum stealth meta-address URI of the
// form "st:eth:0x<132 hex chars>" (66 bytes: 33-byte compressed spending
// pubkey followed by 33-byte compressed viewing pubkey).
// Returns std::nullopt if the prefix, length, hex encoding, or either
// secp256k1 curve point is invalid.
std::optional<StealthMetaAddress> ParseStealthMetaAddress(std::string_view uri);

// Formats a validated StealthMetaAddress into canonical lowercase
// "st:eth:0x<132 hex chars>" representation.
// Returns std::nullopt if either compressed secp256k1 public key is invalid.
std::optional<std::string> FormatStealthMetaAddress(
    const StealthMetaAddress& meta);

// Generates an EIP-5564 Scheme ID 1 stealth address for `meta` using the
// caller-supplied 32-byte `ephemeral_privkey`:
//   1. S = ephemeral_privkey * viewing_pubkey (compressed 33 bytes)
//   2. h = keccak256(S); view_tag = h[0]
//   3. P_stealth = spending_pubkey + h * G
//   4. stealth_address = EthAddress::FromPublicKey(uncompressed_64(P_stealth))
// Returns std::nullopt if `ephemeral_privkey` is not a valid secp256k1 scalar,
// either key in `meta` is not a valid compressed secp256k1 point, or the
// resulting stealth public key is invalid.
std::optional<StealthAddressOutput> GenerateStealthAddress(
    const StealthMetaAddress& meta,
    base::span<const uint8_t, kStealthPrivateKeySize> ephemeral_privkey);

// Checks whether an EIP-5564 Scheme ID 1 announcement belongs to the recipient
// identified by (`viewing_privkey`, `spending_pubkey`).
// Uses `expected_view_tag` as a 1-byte fast-path prefilter to reject ~255/256
// non-matching announcements after a single ECDH multiplication and Keccak-256
// hash, before computing the full stealth public key and Ethereum address.
// Returns false on any invalid key material or mismatch.
bool CheckStealthAddress(
    base::span<const uint8_t, kStealthPrivateKeySize> viewing_privkey,
    base::span<const uint8_t, kStealthPublicKeySize> spending_pubkey,
    base::span<const uint8_t, kStealthPublicKeySize> ephemeral_pubkey,
    uint8_t expected_view_tag,
    const EthAddress& expected_stealth_address);

// Computes the spendable 32-byte secp256k1 private key for a stealth payment:
//   p_stealth = (spending_privkey + keccak256(viewing_privkey *
//                ephemeral_pubkey)) mod n
// Callers must securely zero the returned buffer (e.g. via
// crypto::SecureZeroBuffer) once the key is no longer needed.
// Returns std::nullopt if any input key is invalid or if the derived scalar
// is zero / out of range.
std::optional<std::array<uint8_t, kStealthPrivateKeySize>>
ComputeStealthPrivateKey(
    base::span<const uint8_t, kStealthPrivateKeySize> viewing_privkey,
    base::span<const uint8_t, kStealthPrivateKeySize> spending_privkey,
    base::span<const uint8_t, kStealthPublicKeySize> ephemeral_pubkey);

}  // namespace brave_wallet

#endif  // BRAVE_COMPONENTS_BRAVE_WALLET_BROWSER_STEALTH_ADDRESS_UTILS_H_
