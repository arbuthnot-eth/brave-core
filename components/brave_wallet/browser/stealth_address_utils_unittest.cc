/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "brave/components/brave_wallet/browser/stealth_address_utils.h"

#include <stddef.h>
#include <stdint.h>

#include <array>
#include <optional>
#include <string>
#include <string_view>

#include "base/check.h"
#include "base/check_op.h"
#include "base/containers/span.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "brave/components/brave_wallet/browser/internal/hd_key.h"
#include "brave/components/brave_wallet/common/eth_address.h"
#include "testing/gtest/include/gtest/gtest.h"

namespace brave_wallet {

namespace {

template <size_t N>
std::array<uint8_t, N> HexToFixedArray(std::string_view hex) {
  std::array<uint8_t, N> out = {};
  CHECK(base::HexStringToSpan(hex, out));
  return out;
}

EthAddress EthAddressFromPrivateKey(
    base::span<const uint8_t, kStealthPrivateKeySize> private_key) {
  auto hd_key = HDKey::GenerateFromPrivateKey(private_key);
  CHECK(hd_key);
  auto uncompressed = hd_key->GetUncompressedPublicKey();
  CHECK_EQ(uncompressed.size(), 65u);
  CHECK_EQ(uncompressed[0], 0x04);
  return EthAddress::FromPublicKey(
      base::span(uncompressed).last<kEthPublicKeyLength>());
}

// Deterministic EIP-5564 Scheme ID 1 Vector 1:
//   p_spend = keccak256("brave-stealth-test-spending-key-1")
//   p_view  = keccak256("brave-stealth-test-viewing-key-1")
//   p_eph   = keccak256("brave-stealth-test-ephemeral-key-1")
constexpr std::string_view kVec1SpendingPrivHex =
    "bcff1b12ff6950f4c54450096ec525c7716ff01a0db44a05c8b19c28e86d9c5a";
constexpr std::string_view kVec1ViewingPrivHex =
    "cb1cd697b26fe91b35a60431e919629683d2cad3ba950f784dd2820ea4001997";
constexpr std::string_view kVec1EphemeralPrivHex =
    "c86d5ee6092876e5317ab219c3cdbb3d7b667f74982c7ad4c15c1fa651324c36";
constexpr std::string_view kVec1SpendingPubHex =
    "0238855b723a323d155a600d553d0bc6da50838df3097425a9b2506c1d8da29600";
constexpr std::string_view kVec1ViewingPubHex =
    "024d9c5d51c57ac6f9c0de7eaf93703d2d1eef8831244d0b0e83969de231f6fdda";
constexpr std::string_view kVec1EphemeralPubHex =
    "03fd80fc887f006914696f7c79bd76fafe95c43cba4e79098ca6ab2b27873d996e";
constexpr uint8_t kVec1ExpectedViewTag = 0x17;
constexpr std::string_view kVec1ExpectedStealthAddress =
    "0x461778cb5cd406f7be21b64dca6c737451e38ca8";
constexpr std::string_view kVec1ExpectedStealthPrivHex =
    "d407643e793e95d8cd66b74f8ca43b354869234ffae11f4404db1ea2491a9d6c";

// Deterministic EIP-5564 Scheme ID 1 Vector 2 (small auditable scalars 1, 2,
// 3):
//   P_spend = 1*G, P_view = 2*G, P_eph = 3*G => S = 6*G
constexpr std::string_view kVec2SpendingPrivHex =
    "0000000000000000000000000000000000000000000000000000000000000001";
constexpr std::string_view kVec2ViewingPrivHex =
    "0000000000000000000000000000000000000000000000000000000000000002";
constexpr std::string_view kVec2EphemeralPrivHex =
    "0000000000000000000000000000000000000000000000000000000000000003";
constexpr std::string_view kVec2SpendingPubHex =
    "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
constexpr std::string_view kVec2ViewingPubHex =
    "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
constexpr std::string_view kVec2EphemeralPubHex =
    "02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
constexpr uint8_t kVec2ExpectedViewTag = 0xcd;
constexpr std::string_view kVec2ExpectedStealthAddress =
    "0x7f7d3bae345ae700dcda65d1b1f98f43835a17c4";
constexpr std::string_view kVec2ExpectedStealthPrivHex =
    "cd36b55d26196fc0b96312b01dd978fc5e380c8afeab49aae283f0ca6a814ff5";

// Valid 0x02 prefix and x = 5 < p, but 5^3 + 7 = 132 is a quadratic
// non-residue modulo p, so this point does NOT lie on secp256k1.
constexpr std::string_view kOffCurveCompressedPointHex =
    "020000000000000000000000000000000000000000000000000000000000000005";

// secp256k1 group order n (invalid as a private scalar; must be in [1, n-1]).
constexpr std::string_view kSecp256k1OrderNHex =
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";

// Cancellation edge case for Vector 2 (p_view = 2, p_eph = 3):
//   p_cancel = (n - keccak256(compressed(6*G))) mod n
//   => P_cancel + h*G = point at infinity, and (p_cancel + h) mod n = 0.
constexpr std::string_view kVec2CancelSpendingPrivHex =
    "32c94aa2d9e6903f469ced4fe22687025c76d05bb09d5690dd4e6dc265b4f14d";
constexpr std::string_view kVec2CancelSpendingPubHex =
    "0312263705a54e50266743e6d8a67f679aedc56e3545d474f7ef55bc250c7e44bc";

}  // namespace

TEST(StealthAddressUtilsTest, ParseAndFormatStealthMetaAddress_Valid) {
  const std::string uri = base::StrCat(
      {kEthStealthMetaAddressPrefix, kVec1SpendingPubHex, kVec1ViewingPubHex});

  auto parsed = ParseStealthMetaAddress(uri);
  ASSERT_TRUE(parsed.has_value());
  EXPECT_EQ(parsed->spending_pubkey,
            HexToFixedArray<kStealthPublicKeySize>(kVec1SpendingPubHex));
  EXPECT_EQ(parsed->viewing_pubkey,
            HexToFixedArray<kStealthPublicKeySize>(kVec1ViewingPubHex));

  auto formatted = FormatStealthMetaAddress(*parsed);
  ASSERT_TRUE(formatted.has_value());
  EXPECT_EQ(*formatted, uri);

  // Uppercase hex body is accepted and normalizes to lowercase on formatting.
  const std::string upper_uri = base::StrCat(
      {kEthStealthMetaAddressPrefix, base::ToUpperASCII(kVec1SpendingPubHex),
       base::ToUpperASCII(kVec1ViewingPubHex)});
  auto parsed_upper = ParseStealthMetaAddress(upper_uri);
  ASSERT_TRUE(parsed_upper.has_value());
  EXPECT_EQ(*parsed_upper, *parsed);
}

TEST(StealthAddressUtilsTest, ParseStealthMetaAddress_RejectsInvalidInputs) {
  const std::string valid_body =
      base::StrCat({kVec1SpendingPubHex, kVec1ViewingPubHex});

  // Wrong or missing prefixes.
  EXPECT_EQ(ParseStealthMetaAddress(""), std::nullopt);
  EXPECT_EQ(ParseStealthMetaAddress(valid_body), std::nullopt);
  EXPECT_EQ(ParseStealthMetaAddress(base::StrCat({"0x", valid_body})),
            std::nullopt);
  EXPECT_EQ(ParseStealthMetaAddress(base::StrCat({"st:sol:0x", valid_body})),
            std::nullopt);
  EXPECT_EQ(ParseStealthMetaAddress(base::StrCat({"ST:ETH:0x", valid_body})),
            std::nullopt);
  EXPECT_EQ(ParseStealthMetaAddress(base::StrCat({"st:eth:0X", valid_body})),
            std::nullopt);

  // Wrong lengths (truncated, odd length, extra bytes).
  EXPECT_EQ(ParseStealthMetaAddress(base::StrCat(
                {kEthStealthMetaAddressPrefix, valid_body.substr(0, 130)})),
            std::nullopt);
  EXPECT_EQ(ParseStealthMetaAddress(base::StrCat(
                {kEthStealthMetaAddressPrefix, valid_body.substr(0, 131)})),
            std::nullopt);
  EXPECT_EQ(ParseStealthMetaAddress(
                base::StrCat({kEthStealthMetaAddressPrefix, valid_body, "00"})),
            std::nullopt);

  // Non-hex characters.
  std::string non_hex = valid_body;
  non_hex[10] = 'g';
  EXPECT_EQ(ParseStealthMetaAddress(
                base::StrCat({kEthStealthMetaAddressPrefix, non_hex})),
            std::nullopt);

  // Invalid prefix byte (0x04 instead of compressed 0x02/0x03).
  std::string bad_spending_tag = std::string(kVec1SpendingPubHex);
  bad_spending_tag[1] = '4';
  EXPECT_EQ(ParseStealthMetaAddress(
                base::StrCat({kEthStealthMetaAddressPrefix, bad_spending_tag,
                              kVec1ViewingPubHex})),
            std::nullopt);

  // Off-curve spending public key.
  EXPECT_EQ(ParseStealthMetaAddress(base::StrCat({kEthStealthMetaAddressPrefix,
                                                  kOffCurveCompressedPointHex,
                                                  kVec1ViewingPubHex})),
            std::nullopt);

  // Off-curve viewing public key.
  EXPECT_EQ(ParseStealthMetaAddress(
                base::StrCat({kEthStealthMetaAddressPrefix, kVec1SpendingPubHex,
                              kOffCurveCompressedPointHex})),
            std::nullopt);

  // FormatStealthMetaAddress also rejects off-curve keys.
  StealthMetaAddress bad_meta;
  bad_meta.spending_pubkey =
      HexToFixedArray<kStealthPublicKeySize>(kOffCurveCompressedPointHex);
  bad_meta.viewing_pubkey =
      HexToFixedArray<kStealthPublicKeySize>(kVec1ViewingPubHex);
  EXPECT_EQ(FormatStealthMetaAddress(bad_meta), std::nullopt);
}

TEST(StealthAddressUtilsTest, DeterministicVector1_FullRoundTrip) {
  const std::string meta_uri = base::StrCat(
      {kEthStealthMetaAddressPrefix, kVec1SpendingPubHex, kVec1ViewingPubHex});
  auto meta = ParseStealthMetaAddress(meta_uri);
  ASSERT_TRUE(meta.has_value());

  const auto spending_priv =
      HexToFixedArray<kStealthPrivateKeySize>(kVec1SpendingPrivHex);
  const auto viewing_priv =
      HexToFixedArray<kStealthPrivateKeySize>(kVec1ViewingPrivHex);
  const auto ephemeral_priv =
      HexToFixedArray<kStealthPrivateKeySize>(kVec1EphemeralPrivHex);

  // 1. Sender generates stealth address.
  auto output = GenerateStealthAddress(*meta, ephemeral_priv);
  ASSERT_TRUE(output.has_value());
  EXPECT_EQ(output->stealth_address.ToHex(), kVec1ExpectedStealthAddress);
  EXPECT_EQ(output->ephemeral_pubkey,
            HexToFixedArray<kStealthPublicKeySize>(kVec1EphemeralPubHex));
  EXPECT_EQ(output->view_tag, kVec1ExpectedViewTag);

  // 2. Recipient checks announcement: exact match succeeds.
  EXPECT_TRUE(CheckStealthAddress(viewing_priv, meta->spending_pubkey,
                                  output->ephemeral_pubkey, output->view_tag,
                                  output->stealth_address));

  // 2a. Wrong view tag is rejected immediately on the fast path.
  EXPECT_FALSE(CheckStealthAddress(
      viewing_priv, meta->spending_pubkey, output->ephemeral_pubkey,
      static_cast<uint8_t>(output->view_tag ^ 0x01), output->stealth_address));

  // 2b. Correct view tag but wrong stealth address is rejected.
  auto wrong_address =
      EthAddress::From0xHex("0x000000000000000000000000000000000000dead");
  ASSERT_TRUE(wrong_address.has_value());
  EXPECT_FALSE(CheckStealthAddress(viewing_priv, meta->spending_pubkey,
                                   output->ephemeral_pubkey, output->view_tag,
                                   *wrong_address));

  // 2c. Different recipient viewing key is rejected.
  auto other_viewing_priv = viewing_priv;
  other_viewing_priv[0] ^= 0x01;
  EXPECT_FALSE(CheckStealthAddress(other_viewing_priv, meta->spending_pubkey,
                                   output->ephemeral_pubkey, output->view_tag,
                                   output->stealth_address));

  // 3. Recipient computes stealth private key to spend funds.
  auto stealth_priv = ComputeStealthPrivateKey(viewing_priv, spending_priv,
                                               output->ephemeral_pubkey);
  ASSERT_TRUE(stealth_priv.has_value());
  EXPECT_EQ(*stealth_priv, HexToFixedArray<kStealthPrivateKeySize>(
                               kVec1ExpectedStealthPrivHex));

  // 4. Verify HDKey / EthAddress derived from p_stealth * G matches output.
  EXPECT_EQ(EthAddressFromPrivateKey(*stealth_priv), output->stealth_address);
}

TEST(StealthAddressUtilsTest, DeterministicVector2_SmallScalarsRoundTrip) {
  StealthMetaAddress meta;
  meta.spending_pubkey =
      HexToFixedArray<kStealthPublicKeySize>(kVec2SpendingPubHex);
  meta.viewing_pubkey =
      HexToFixedArray<kStealthPublicKeySize>(kVec2ViewingPubHex);

  const auto spending_priv =
      HexToFixedArray<kStealthPrivateKeySize>(kVec2SpendingPrivHex);
  const auto viewing_priv =
      HexToFixedArray<kStealthPrivateKeySize>(kVec2ViewingPrivHex);
  const auto ephemeral_priv =
      HexToFixedArray<kStealthPrivateKeySize>(kVec2EphemeralPrivHex);

  auto output = GenerateStealthAddress(meta, ephemeral_priv);
  ASSERT_TRUE(output.has_value());
  EXPECT_EQ(output->stealth_address.ToHex(), kVec2ExpectedStealthAddress);
  EXPECT_EQ(output->ephemeral_pubkey,
            HexToFixedArray<kStealthPublicKeySize>(kVec2EphemeralPubHex));
  EXPECT_EQ(output->view_tag, kVec2ExpectedViewTag);

  EXPECT_TRUE(CheckStealthAddress(viewing_priv, meta.spending_pubkey,
                                  output->ephemeral_pubkey, output->view_tag,
                                  output->stealth_address));

  auto stealth_priv = ComputeStealthPrivateKey(viewing_priv, spending_priv,
                                               output->ephemeral_pubkey);
  ASSERT_TRUE(stealth_priv.has_value());
  EXPECT_EQ(*stealth_priv, HexToFixedArray<kStealthPrivateKeySize>(
                               kVec2ExpectedStealthPrivHex));
  EXPECT_EQ(EthAddressFromPrivateKey(*stealth_priv), output->stealth_address);
}

TEST(StealthAddressUtilsTest, UnlinkabilityAcrossDistinctEphemeralKeys) {
  StealthMetaAddress meta;
  meta.spending_pubkey =
      HexToFixedArray<kStealthPublicKeySize>(kVec1SpendingPubHex);
  meta.viewing_pubkey =
      HexToFixedArray<kStealthPublicKeySize>(kVec1ViewingPubHex);

  const auto eph1 =
      HexToFixedArray<kStealthPrivateKeySize>(kVec1EphemeralPrivHex);
  const auto eph2 =
      HexToFixedArray<kStealthPrivateKeySize>(kVec2EphemeralPrivHex);

  auto out1 = GenerateStealthAddress(meta, eph1);
  auto out2 = GenerateStealthAddress(meta, eph2);
  ASSERT_TRUE(out1.has_value());
  ASSERT_TRUE(out2.has_value());

  EXPECT_NE(out1->stealth_address, out2->stealth_address);
  EXPECT_NE(out1->ephemeral_pubkey, out2->ephemeral_pubkey);
}

TEST(StealthAddressUtilsTest, RejectsZeroOverflowOffCurveAndInfinityEdgeCases) {
  StealthMetaAddress valid_meta;
  valid_meta.spending_pubkey =
      HexToFixedArray<kStealthPublicKeySize>(kVec2SpendingPubHex);
  valid_meta.viewing_pubkey =
      HexToFixedArray<kStealthPublicKeySize>(kVec2ViewingPubHex);

  const std::array<uint8_t, kStealthPrivateKeySize> zero_scalar = {};
  const auto order_n_scalar =
      HexToFixedArray<kStealthPrivateKeySize>(kSecp256k1OrderNHex);
  const auto valid_spending_priv =
      HexToFixedArray<kStealthPrivateKeySize>(kVec2SpendingPrivHex);
  const auto valid_viewing_priv =
      HexToFixedArray<kStealthPrivateKeySize>(kVec2ViewingPrivHex);
  const auto valid_eph_priv =
      HexToFixedArray<kStealthPrivateKeySize>(kVec2EphemeralPrivHex);
  const auto valid_eph_pub =
      HexToFixedArray<kStealthPublicKeySize>(kVec2EphemeralPubHex);
  const auto off_curve_pub =
      HexToFixedArray<kStealthPublicKeySize>(kOffCurveCompressedPointHex);

  // Zero and >= n ephemeral private keys must be rejected.
  EXPECT_EQ(GenerateStealthAddress(valid_meta, zero_scalar), std::nullopt);
  EXPECT_EQ(GenerateStealthAddress(valid_meta, order_n_scalar), std::nullopt);

  // Off-curve meta keys passed directly in struct must be rejected.
  StealthMetaAddress off_curve_meta = valid_meta;
  off_curve_meta.viewing_pubkey = off_curve_pub;
  EXPECT_EQ(GenerateStealthAddress(off_curve_meta, valid_eph_priv),
            std::nullopt);

  off_curve_meta = valid_meta;
  off_curve_meta.spending_pubkey = off_curve_pub;
  EXPECT_EQ(GenerateStealthAddress(off_curve_meta, valid_eph_priv),
            std::nullopt);

  // CheckStealthAddress rejects invalid scalars and off-curve points.
  const auto expected_addr =
      EthAddress::From0xHex(kVec2ExpectedStealthAddress).value();
  EXPECT_FALSE(CheckStealthAddress(zero_scalar, valid_meta.spending_pubkey,
                                   valid_eph_pub, kVec2ExpectedViewTag,
                                   expected_addr));
  EXPECT_FALSE(CheckStealthAddress(order_n_scalar, valid_meta.spending_pubkey,
                                   valid_eph_pub, kVec2ExpectedViewTag,
                                   expected_addr));
  EXPECT_FALSE(CheckStealthAddress(valid_viewing_priv, off_curve_pub,
                                   valid_eph_pub, kVec2ExpectedViewTag,
                                   expected_addr));
  EXPECT_FALSE(CheckStealthAddress(valid_viewing_priv,
                                   valid_meta.spending_pubkey, off_curve_pub,
                                   kVec2ExpectedViewTag, expected_addr));

  // ComputeStealthPrivateKey rejects invalid scalars and off-curve points.
  EXPECT_EQ(
      ComputeStealthPrivateKey(zero_scalar, valid_spending_priv, valid_eph_pub),
      std::nullopt);
  EXPECT_EQ(
      ComputeStealthPrivateKey(valid_viewing_priv, zero_scalar, valid_eph_pub),
      std::nullopt);
  EXPECT_EQ(ComputeStealthPrivateKey(valid_viewing_priv, order_n_scalar,
                                     valid_eph_pub),
            std::nullopt);
  EXPECT_EQ(ComputeStealthPrivateKey(valid_viewing_priv, valid_spending_priv,
                                     off_curve_pub),
            std::nullopt);

  // Point-at-infinity / zero-private-key cancellation edge case:
  // P_cancel + h*G == O and (p_cancel + h) mod n == 0 must both fail closed.
  StealthMetaAddress cancel_meta;
  cancel_meta.spending_pubkey =
      HexToFixedArray<kStealthPublicKeySize>(kVec2CancelSpendingPubHex);
  cancel_meta.viewing_pubkey = valid_meta.viewing_pubkey;
  EXPECT_EQ(GenerateStealthAddress(cancel_meta, valid_eph_priv), std::nullopt);

  const auto cancel_spending_priv =
      HexToFixedArray<kStealthPrivateKeySize>(kVec2CancelSpendingPrivHex);
  EXPECT_EQ(ComputeStealthPrivateKey(valid_viewing_priv, cancel_spending_priv,
                                     valid_eph_pub),
            std::nullopt);
  EXPECT_FALSE(CheckStealthAddress(valid_viewing_priv,
                                   cancel_meta.spending_pubkey, valid_eph_pub,
                                   kVec2ExpectedViewTag, expected_addr));
}

}  // namespace brave_wallet
