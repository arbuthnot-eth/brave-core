/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "brave/components/brave_wallet/browser/x402_payment_utils.h"

#include <array>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>
#include <utility>

#include "base/base64.h"
#include "base/strings/strcat.h"
#include "base/strings/string_number_conversions.h"
#include "base/values.h"
#include "brave/components/brave_wallet/common/brave_wallet.mojom.h"
#include "brave/components/brave_wallet/common/eth_address.h"
#include "brave/components/brave_wallet/common/eth_request_helper.h"
#include "brave/components/brave_wallet/common/eth_sign_typed_data_helper.h"
#include "brave/components/brave_wallet/common/string_utils.h"
#include "testing/gtest/include/gtest/gtest.h"

namespace brave_wallet {

namespace {

constexpr char kBaseUsdcAddress[] =
    "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
constexpr char kEthMainnetUsdcAddress[] =
    "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48";
constexpr char kSolanaUsdcMint[] =
    "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
constexpr char kSolanaPayee[] = "3Lu176FQzbQJCc8iL9PnmALbpMPhZeknoturApnXRDJw";
constexpr char kPayerAddress[] = "0xCD2a3d9F938E13CD947Ec05AbC7FE734Df8DD826";
constexpr char kPayeeAddress[] = "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB";
constexpr char kZeroEthAddress[] = "0x0000000000000000000000000000000000000000";

constexpr char kBaseUsdcV2Json[] = R"({
  "x402Version": 2,
  "resource": {
    "url": "https://api.example.com/v1/premium-article",
    "description": "Premium research briefing",
    "mimeType": "application/json"
  },
  "accepts": [
    {
      "scheme": "exact",
      "network": "eip155:8453",
      "amount": "100000",
      "payTo": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB",
      "maxTimeoutSeconds": 300,
      "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      "extra": {
        "name": "USD Coin",
        "version": "2"
      }
    }
  ]
})";

constexpr char kEthMainnetV1Json[] = R"({
  "x402Version": 1,
  "accepts": [
    {
      "scheme": "exact",
      "network": "eip155:1",
      "maxAmountRequired": "2500000",
      "resource": "https://news.example.org/issue/42",
      "description": "Single issue unlock",
      "mimeType": "text/html",
      "payTo": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB",
      "maxTimeoutSeconds": 120,
      "asset": "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48",
      "extra": {
        "name": "USD Coin",
        "version": "2"
      }
    }
  ]
})";

std::array<uint8_t, kX402Eip3009NonceLength> MakeTestNonce() {
  std::array<uint8_t, kX402Eip3009NonceLength> nonce = {};
  for (size_t i = 0; i < nonce.size(); ++i) {
    nonce[i] = static_cast<uint8_t>(i + 1);
  }
  return nonce;
}

X402SpendCap BaseUsdcCap(uint256_t max_amount) {
  return {.chain_id = mojom::kBaseMainnetChainId,
          .asset = kBaseUsdcAddress,
          .max_amount = max_amount};
}

// Returns a well-formed v2 Base USDC entry with the given scheme, network and
// additional `extra` members.
std::string MakeEntry(std::string_view scheme,
                      std::string_view network,
                      std::string_view more_extra = "") {
  return base::StrCat(
      {R"({"scheme": ")", scheme, R"(", "network": ")", network,
       R"(", "amount": "100", "payTo": ")", kPayeeAddress, R"(", "asset": ")",
       kBaseUsdcAddress,
       R"(", "maxTimeoutSeconds": 60, "extra": {"name": "USD Coin", )",
       R"("version": "2")", more_extra, "}}"});
}

std::string MakeChallenge(std::string_view entries,
                          std::string_view description = "") {
  return base::StrCat(
      {R"({"x402Version": 2, "resource": {"url": "https://api.example.com/a", )",
       R"("description": ")", description, R"("}, "accepts": [)", entries,
       "]}"});
}

}  // namespace

TEST(X402PaymentUtilsTest, ParseBase64HeaderBaseUsdcV2) {
  const std::string encoded = base::Base64Encode(kBaseUsdcV2Json);
  auto parsed = ParseX402PaymentRequiredHeader(encoded);
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->size(), 1u);

  const X402PaymentRequirements& req = parsed->at(0);
  EXPECT_EQ(req.x402_version, 2u);
  EXPECT_EQ(req.coin, mojom::CoinType::ETH);
  EXPECT_EQ(req.scheme, kX402SchemeExact);
  EXPECT_EQ(req.network, "eip155:8453");
  EXPECT_EQ(req.chain_id, mojom::kBaseMainnetChainId);
  EXPECT_EQ(req.evm_chain_id, 8453u);
  EXPECT_EQ(req.max_amount_required, uint256_t{100000u});
  EXPECT_EQ(req.resource, "https://api.example.com/v1/premium-article");
  EXPECT_EQ(req.description, "Premium research briefing");
  EXPECT_EQ(req.mime_type, "application/json");
  EXPECT_EQ(req.pay_to, kPayeeAddress);
  ASSERT_TRUE(req.pay_to_eth_address.has_value());
  EXPECT_EQ(req.pay_to_eth_address->ToChecksumAddress(), kPayeeAddress);
  EXPECT_EQ(req.asset, kBaseUsdcAddress);
  ASSERT_TRUE(req.asset_eth_address.has_value());
  EXPECT_EQ(req.asset_eth_address->ToChecksumAddress(), kBaseUsdcAddress);
  EXPECT_EQ(req.max_timeout_seconds, 300u);
  EXPECT_EQ(req.token_name, "USD Coin");
  EXPECT_EQ(req.token_version, "2");
}

TEST(X402PaymentUtilsTest, ParseRawJsonEthMainnetV1) {
  auto parsed = ParseX402PaymentRequiredHeader(kEthMainnetV1Json);
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->size(), 1u);

  const X402PaymentRequirements& req = parsed->at(0);
  EXPECT_EQ(req.x402_version, 1u);
  EXPECT_EQ(req.coin, mojom::CoinType::ETH);
  EXPECT_EQ(req.network, "eip155:1");
  EXPECT_EQ(req.chain_id, mojom::kMainnetChainId);
  EXPECT_EQ(req.evm_chain_id, 1u);
  EXPECT_EQ(req.max_amount_required, uint256_t{2500000u});
  EXPECT_EQ(req.resource, "https://news.example.org/issue/42");
  EXPECT_EQ(req.pay_to, kPayeeAddress);
  EXPECT_EQ(req.asset, kEthMainnetUsdcAddress);
  EXPECT_EQ(req.max_timeout_seconds, 120u);
}

TEST(X402PaymentUtilsTest, ParseV1NetworkAliasAndSolanaMultiAccepts) {
  constexpr char kMultiChainJson[] = R"({
    "x402Version": 1,
    "accepts": [
      {
        "scheme": "exact",
        "network": "base",
        "maxAmountRequired": "50000",
        "resource": "https://brave.com/api/data",
        "payTo": "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "maxTimeoutSeconds": 60,
        "asset": "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        "extra": {
          "name": "USD Coin",
          "version": "2"
        }
      },
      {
        "scheme": "exact",
        "network": "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
        "maxAmountRequired": "50000",
        "resource": "https://brave.com/api/data",
        "payTo": "3Lu176FQzbQJCc8iL9PnmALbpMPhZeknoturApnXRDJw",
        "maxTimeoutSeconds": 60,
        "asset": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
      }
    ]
  })";

  auto parsed = ParseX402PaymentRequiredHeader(kMultiChainJson);
  ASSERT_TRUE(parsed.has_value());
  ASSERT_EQ(parsed->size(), 2u);

  EXPECT_EQ(parsed->at(0).coin, mojom::CoinType::ETH);
  EXPECT_EQ(parsed->at(0).network, "eip155:8453");
  EXPECT_EQ(parsed->at(0).chain_id, mojom::kBaseMainnetChainId);
  // Lowercase EVM addresses are normalized to EIP-55 checksum form.
  EXPECT_EQ(parsed->at(0).pay_to, kPayeeAddress);
  EXPECT_EQ(parsed->at(0).asset, kBaseUsdcAddress);

  EXPECT_EQ(parsed->at(1).coin, mojom::CoinType::SOL);
  EXPECT_EQ(parsed->at(1).network, "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp");
  EXPECT_EQ(parsed->at(1).chain_id, mojom::kSolanaMainnet);
  EXPECT_FALSE(parsed->at(1).evm_chain_id.has_value());
  EXPECT_FALSE(parsed->at(1).pay_to_eth_address.has_value());
  EXPECT_FALSE(parsed->at(1).asset_eth_address.has_value());
  EXPECT_EQ(parsed->at(1).pay_to, kSolanaPayee);
  EXPECT_EQ(parsed->at(1).asset, kSolanaUsdcMint);
}

TEST(X402PaymentUtilsTest, RejectsInvalidBase64AndJson) {
  EXPECT_EQ(ParseX402PaymentRequiredHeader("").error(),
            X402ParseError::kInvalidBase64);
  EXPECT_EQ(ParseX402PaymentRequiredHeader("   \t\n  ").error(),
            X402ParseError::kInvalidBase64);
  EXPECT_EQ(ParseX402PaymentRequiredHeader("not!valid!base64===").error(),
            X402ParseError::kInvalidBase64);
  EXPECT_EQ(ParseX402PaymentRequiredHeader("{not valid json").error(),
            X402ParseError::kInvalidJson);
  // Strict RFC JSON rejects trailing commas.
  EXPECT_EQ(
      ParseX402PaymentRequiredHeader(R"({"x402Version": 2, "accepts": [],})")
          .error(),
      X402ParseError::kInvalidJson);
  // Base64-encoded non-JSON payload.
  EXPECT_EQ(
      ParseX402PaymentRequiredHeader(base::Base64Encode("plain text")).error(),
      X402ParseError::kInvalidJson);
  // Empty accepts array.
  EXPECT_EQ(
      ParseX402PaymentRequiredHeader(R"({"x402Version": 2, "accepts": []})")
          .error(),
      X402ParseError::kInvalidJson);
  // Oversized header rejected.
  const std::string oversized(kX402MaxHeaderBytes + 1, 'A');
  EXPECT_EQ(ParseX402PaymentRequiredHeader(oversized).error(),
            X402ParseError::kInvalidJson);
}

TEST(X402PaymentUtilsTest, RejectsUnsupportedVersionSchemeAndNetwork) {
  // Unsupported version (v3, v0, string version).
  EXPECT_EQ(
      ParseX402PaymentRequiredHeader(R"({"x402Version": 3, "accepts": [{}]})")
          .error(),
      X402ParseError::kUnsupportedVersion);
  EXPECT_EQ(
      ParseX402PaymentRequiredHeader(R"({"x402Version": "2", "accepts": [{}]})")
          .error(),
      X402ParseError::kUnsupportedVersion);

  // Unsupported scheme.
  constexpr char kBadScheme[] = R"({
    "x402Version": 2,
    "resource": {"url": "https://api.example.com/item"},
    "accepts": [{
      "scheme": "upto",
      "network": "eip155:8453",
      "amount": "100",
      "payTo": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB",
      "maxTimeoutSeconds": 60,
      "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
    }]
  })";
  EXPECT_EQ(ParseX402PaymentRequiredHeader(kBadScheme).error(),
            X402ParseError::kUnsupportedScheme);

  // Unknown EVM chain ID.
  constexpr char kUnknownChain[] = R"({
    "x402Version": 2,
    "resource": {"url": "https://api.example.com/item"},
    "accepts": [{
      "scheme": "exact",
      "network": "eip155:99999999",
      "amount": "100",
      "payTo": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB",
      "maxTimeoutSeconds": 60,
      "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
    }]
  })";
  EXPECT_EQ(ParseX402PaymentRequiredHeader(kUnknownChain).error(),
            X402ParseError::kUnsupportedNetwork);

  // Short alias ("base") is rejected in x402Version 2 (CAIP-2 required).
  constexpr char kAliasInV2[] = R"({
    "x402Version": 2,
    "resource": {"url": "https://api.example.com/item"},
    "accepts": [{
      "scheme": "exact",
      "network": "base",
      "amount": "100",
      "payTo": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB",
      "maxTimeoutSeconds": 60,
      "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
    }]
  })";
  EXPECT_EQ(ParseX402PaymentRequiredHeader(kAliasInV2).error(),
            X402ParseError::kUnsupportedNetwork);
}

TEST(X402PaymentUtilsTest, RejectsInvalidAddressesAmountsAndTimeouts) {
  auto make_payload = [](std::string_view amount, std::string_view pay_to,
                         std::string_view asset, std::string_view timeout,
                         std::string_view resource =
                             "https://api.example.com/v1/resource") {
    return std::string(R"({"x402Version": 2, "resource": {"url": ")") +
           std::string(resource) +
           R"("}, "accepts": [{"scheme": "exact", "network": "eip155:8453", "amount": ")" +
           std::string(amount) + R"(", "payTo": ")" + std::string(pay_to) +
           R"(", "asset": ")" + std::string(asset) +
           R"(", "maxTimeoutSeconds": )" + std::string(timeout) + R"(}]})";
  };

  // Zero amount.
  EXPECT_EQ(ParseX402PaymentRequiredHeader(
                make_payload("0", kPayeeAddress, kBaseUsdcAddress, "60"))
                .error(),
            X402ParseError::kZeroAmount);
  EXPECT_EQ(ParseX402PaymentRequiredHeader(
                make_payload("0000", kPayeeAddress, kBaseUsdcAddress, "60"))
                .error(),
            X402ParseError::kZeroAmount);

  // Malformed / negative / hex / scientific / overflowing uint256 amounts.
  for (const char* bad_amount :
       {"", "-100", "+100", "0x64", "1e6", "10.5", " 100",
        // 2^256 (max uint256 + 1)
        "1157920892373161954235709850086879078532699846656405640394575840079131"
        "29639936"}) {
    SCOPED_TRACE(bad_amount);
    EXPECT_EQ(
        ParseX402PaymentRequiredHeader(
            make_payload(bad_amount, kPayeeAddress, kBaseUsdcAddress, "60"))
            .error(),
        X402ParseError::kInvalidAmount);
  }

  // Max uint256_t succeeds at parser level (policy spend-cap rejects it later).
  const std::string max_uint256_str =
      Uint256ValueToBase10(std::numeric_limits<uint256_t>::max());
  auto max_parsed = ParseX402PaymentRequiredHeader(
      make_payload(max_uint256_str, kPayeeAddress, kBaseUsdcAddress, "60"));
  ASSERT_TRUE(max_parsed.has_value());
  EXPECT_EQ(max_parsed->at(0).max_amount_required,
            std::numeric_limits<uint256_t>::max());

  // Zero payee, bad EIP-55 checksum payee, malformed payee.
  EXPECT_EQ(ParseX402PaymentRequiredHeader(
                make_payload("100", kZeroEthAddress, kBaseUsdcAddress, "60"))
                .error(),
            X402ParseError::kInvalidPayTo);
  // Flip one character case in checksummed address to break EIP-55.
  EXPECT_EQ(
      ParseX402PaymentRequiredHeader(
          make_payload("100", "0xBbbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB",
                       kBaseUsdcAddress, "60"))
          .error(),
      X402ParseError::kInvalidPayTo);
  EXPECT_EQ(ParseX402PaymentRequiredHeader(
                make_payload("100", "not-an-address", kBaseUsdcAddress, "60"))
                .error(),
            X402ParseError::kInvalidPayTo);

  // Zero asset & malformed asset.
  EXPECT_EQ(ParseX402PaymentRequiredHeader(
                make_payload("100", kPayeeAddress, kZeroEthAddress, "60"))
                .error(),
            X402ParseError::kInvalidAsset);
  EXPECT_EQ(ParseX402PaymentRequiredHeader(
                make_payload("100", kPayeeAddress, "0x1234", "60"))
                .error(),
            X402ParseError::kInvalidAsset);

  // Out-of-bounds timeouts (0, negative, > 3600s).
  EXPECT_EQ(ParseX402PaymentRequiredHeader(
                make_payload("100", kPayeeAddress, kBaseUsdcAddress, "0"))
                .error(),
            X402ParseError::kTimeoutOutOfBounds);
  EXPECT_EQ(ParseX402PaymentRequiredHeader(
                make_payload("100", kPayeeAddress, kBaseUsdcAddress, "-5"))
                .error(),
            X402ParseError::kTimeoutOutOfBounds);
  EXPECT_EQ(ParseX402PaymentRequiredHeader(
                make_payload("100", kPayeeAddress, kBaseUsdcAddress, "3601"))
                .error(),
            X402ParseError::kTimeoutOutOfBounds);

  // Non-HTTP(S) resource URL rejected.
  EXPECT_EQ(ParseX402PaymentRequiredHeader(make_payload("100", kPayeeAddress,
                                                        kBaseUsdcAddress, "60",
                                                        "javascript:alert(1)"))
                .error(),
            X402ParseError::kInvalidJson);

  // Conflicting `amount` and `maxAmountRequired` rejected.
  constexpr char kConflictingAmounts[] = R"({
    "x402Version": 2,
    "resource": {"url": "https://api.example.com/item"},
    "accepts": [{
      "scheme": "exact",
      "network": "eip155:8453",
      "amount": "100",
      "maxAmountRequired": "999999",
      "payTo": "0xbBbBBBBbbBBBbbbBbbBbbbbBBbBbbbbBbBbbBBbB",
      "maxTimeoutSeconds": 60,
      "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
    }]
  })";
  EXPECT_EQ(ParseX402PaymentRequiredHeader(kConflictingAmounts).error(),
            X402ParseError::kInvalidAmount);
}

TEST(X402PaymentUtilsTest, ValidateX402PaymentPolicy) {
  auto parsed = ParseX402PaymentRequiredHeader(kBaseUsdcV2Json);
  ASSERT_TRUE(parsed.has_value());
  const X402PaymentRequirements& req = parsed->at(0);

  // Within spend cap (100000 <= 500000) and timeout (300 <= 300).
  EXPECT_TRUE(
      ValidateX402PaymentPolicy(req, BaseUsdcCap(500000u), 300u).has_value());
  // Exact boundary match passes.
  EXPECT_TRUE(
      ValidateX402PaymentPolicy(req, BaseUsdcCap(100000u), 300u).has_value());

  // Exceeds origin spend cap.
  EXPECT_EQ(ValidateX402PaymentPolicy(req, BaseUsdcCap(99999u), 300u).error(),
            X402ParseError::kExceedsOriginSpendCap);
  EXPECT_EQ(ValidateX402PaymentPolicy(req, BaseUsdcCap(0u), 300u).error(),
            X402ParseError::kExceedsOriginSpendCap);

  // Exceeds allowed timeout ceiling.
  EXPECT_EQ(ValidateX402PaymentPolicy(req, BaseUsdcCap(500000u), 120u).error(),
            X402ParseError::kTimeoutOutOfBounds);
  EXPECT_EQ(ValidateX402PaymentPolicy(req, BaseUsdcCap(500000u), 0u).error(),
            X402ParseError::kTimeoutOutOfBounds);

  // Mutated zero amount rejected by policy defense-in-depth.
  X402PaymentRequirements zero_req = req;
  zero_req.max_amount_required = 0u;
  EXPECT_EQ(
      ValidateX402PaymentPolicy(zero_req, BaseUsdcCap(500000u), 300u).error(),
      X402ParseError::kZeroAmount);
}

TEST(X402PaymentUtilsTest, SkipsUnsupportedOffers) {
  const std::string good = MakeEntry("exact", "eip155:8453");
  const std::string permit2 = MakeEntry(
      "exact", "eip155:8453", R"(, "assetTransferMethod": "permit2")");
  const std::string escrow =
      MakeEntry("exact", "eip155:8453", R"(, "paymentFlow": "escrow")");

  for (const std::string& unsupported :
       {MakeEntry("upto", "eip155:8453"), MakeEntry("exact", "eip155:99999999"),
        permit2, escrow}) {
    SCOPED_TRACE(unsupported);
    for (const std::string& entries :
         {base::StrCat({unsupported, ",", good}),
          base::StrCat({good, ",", unsupported})}) {
      auto parsed = ParseX402PaymentRequiredHeader(MakeChallenge(entries));
      ASSERT_TRUE(parsed.has_value());
      ASSERT_EQ(parsed->size(), 1u);
      EXPECT_EQ(parsed->at(0).chain_id, mojom::kBaseMainnetChainId);
    }
  }

  // With nothing usable, the first entry's reason is reported.
  EXPECT_EQ(ParseX402PaymentRequiredHeader(
                MakeChallenge(base::StrCat({permit2, ",", escrow})))
                .error(),
            X402ParseError::kUnsupportedAssetTransferMethod);
  EXPECT_EQ(ParseX402PaymentRequiredHeader(MakeChallenge(escrow)).error(),
            X402ParseError::kUnsupportedPaymentFlow);

  // A malformed entry is not skipped.
  EXPECT_EQ(ParseX402PaymentRequiredHeader(
                MakeChallenge(
                    base::StrCat({good, ",",
                                  MakeEntry("exact", "eip155:8453",
                                            R"(, "assetTransferMethod": 1)")})))
                .error(),
            X402ParseError::kInvalidJson);
}

TEST(X402PaymentUtilsTest, AcceptsExplicitDefaultsInExtra) {
  auto parsed = ParseX402PaymentRequiredHeader(MakeChallenge(MakeEntry(
      "exact", "eip155:8453",
      R"(, "assetTransferMethod": "eip3009", "paymentFlow": "authorization")")));
  ASSERT_TRUE(parsed.has_value());
  EXPECT_EQ(parsed->size(), 1u);
}

TEST(X402PaymentUtilsTest, DropsOversizedDescription) {
  auto parsed = ParseX402PaymentRequiredHeader(
      MakeChallenge(MakeEntry("exact", "eip155:8453"), std::string(257, 'a')));
  ASSERT_TRUE(parsed.has_value());
  EXPECT_EQ(parsed->at(0).description, "");
}

TEST(X402PaymentUtilsTest, SpendCapIsBoundToAsset) {
  auto parsed = ParseX402PaymentRequiredHeader(kBaseUsdcV2Json);
  ASSERT_TRUE(parsed.has_value());

  X402SpendCap other_asset = BaseUsdcCap(500000u);
  other_asset.asset = kEthMainnetUsdcAddress;
  EXPECT_EQ(ValidateX402PaymentPolicy(parsed->at(0), other_asset, 300u).error(),
            X402ParseError::kAssetNotAllowed);

  X402SpendCap other_chain = BaseUsdcCap(500000u);
  other_chain.chain_id = mojom::kMainnetChainId;
  EXPECT_EQ(ValidateX402PaymentPolicy(parsed->at(0), other_chain, 300u).error(),
            X402ParseError::kAssetNotAllowed);
}

TEST(X402PaymentUtilsTest, BuildEip3009AuthorizationTypedDataMatchesEip712) {
  auto parsed = ParseX402PaymentRequiredHeader(kBaseUsdcV2Json);
  ASSERT_TRUE(parsed.has_value());
  const X402PaymentRequirements& req = parsed->at(0);

  const auto from = EthAddress::From0xHex(kPayerAddress);
  ASSERT_TRUE(from.has_value());
  const auto nonce = MakeTestNonce();

  auto typed_data = BuildEip3009AuthorizationTypedData(
      req, *from, /*valid_after=*/1700000000u, /*valid_before=*/1700000300u,
      nonce);
  ASSERT_TRUE(typed_data.has_value());

  EXPECT_EQ(*typed_data->FindString("primaryType"),
            "TransferWithAuthorization");
  EXPECT_EQ(*typed_data->FindStringByDottedPath("domain.name"), "USD Coin");
  EXPECT_EQ(*typed_data->FindStringByDottedPath("domain.version"), "2");
  EXPECT_EQ(typed_data->FindIntByDottedPath("domain.chainId"), 8453);
  EXPECT_EQ(*typed_data->FindStringByDottedPath("domain.verifyingContract"),
            kBaseUsdcAddress);

  EXPECT_EQ(*typed_data->FindStringByDottedPath("message.from"), kPayerAddress);
  EXPECT_EQ(*typed_data->FindStringByDottedPath("message.to"), kPayeeAddress);
  EXPECT_EQ(*typed_data->FindStringByDottedPath("message.value"), "100000");
  EXPECT_EQ(*typed_data->FindStringByDottedPath("message.validAfter"),
            "1700000000");
  EXPECT_EQ(*typed_data->FindStringByDottedPath("message.validBefore"),
            "1700000300");
  EXPECT_EQ(
      *typed_data->FindStringByDottedPath("message.nonce"),
      "0x0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20");

  // Feed directly into Brave Wallet's real `eth_signTypedData_v4` parser to
  // prove end-to-end EIP-712 hashing compatibility.
  base::ListValue sign_params;
  sign_params.Append(kPayerAddress);
  sign_params.Append(base::Value(std::move(*typed_data)));

  auto eth_sign_typed_data = ParseEthSignTypedDataParams(
      sign_params, EthSignTypedDataHelper::Version::kV4);
  ASSERT_TRUE(eth_sign_typed_data);
  EXPECT_EQ(eth_sign_typed_data->primary_type, "TransferWithAuthorization");
  EXPECT_EQ(eth_sign_typed_data->chain_id, mojom::kBaseMainnetChainId);

  // Verified EIP-712 domain separator for Base Mainnet USDC
  // (name="USD Coin", version="2", chainId=8453,
  //  verifyingContract=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913).
  EXPECT_EQ(base::HexEncodeLower(eth_sign_typed_data->domain_hash),
            "02fa7265e7c5d81118673727957699e4d68f74cd74b7db77da710fe8a2c7834f");

  // Verified EIP-3009 TransferWithAuthorization struct hash for the test
  // vector above.
  EXPECT_EQ(base::HexEncodeLower(eth_sign_typed_data->primary_hash),
            "a732fa1eb09f8dbf81d9c2f16c9dd5dfced676d66ac2a874aa06ae588e1852d8");
}

TEST(X402PaymentUtilsTest, BuildEip3009RejectsInvalidInputs) {
  auto parsed = ParseX402PaymentRequiredHeader(kBaseUsdcV2Json);
  ASSERT_TRUE(parsed.has_value());
  const X402PaymentRequirements& req = parsed->at(0);

  const auto from = EthAddress::From0xHex(kPayerAddress);
  ASSERT_TRUE(from.has_value());
  const auto nonce = MakeTestNonce();

  // Zero `from` address rejected.
  EXPECT_FALSE(
      BuildEip3009AuthorizationTypedData(req, EthAddress::ZeroAddress(),
                                         1700000000u, 1700000300u, nonce)
          .has_value());

  // Inverted or zero-width validity window rejected (`valid_before <=
  // valid_after`).
  EXPECT_FALSE(BuildEip3009AuthorizationTypedData(req, *from, 1700000300u,
                                                  1700000300u, nonce)
                   .has_value());
  EXPECT_FALSE(BuildEip3009AuthorizationTypedData(req, *from, 1700000301u,
                                                  1700000300u, nonce)
                   .has_value());

  // Missing EIP-712 token name or version rejected.
  X402PaymentRequirements missing_name = req;
  missing_name.token_name.clear();
  EXPECT_FALSE(BuildEip3009AuthorizationTypedData(
                   missing_name, *from, 1700000000u, 1700000300u, nonce)
                   .has_value());

  X402PaymentRequirements missing_version = req;
  missing_version.token_version.clear();
  EXPECT_FALSE(BuildEip3009AuthorizationTypedData(
                   missing_version, *from, 1700000000u, 1700000300u, nonce)
                   .has_value());

  // Non-EVM (Solana) requirement rejected by EVM EIP-3009 builder.
  X402PaymentRequirements sol_req = req;
  sol_req.coin = mojom::CoinType::SOL;
  sol_req.evm_chain_id = std::nullopt;
  EXPECT_FALSE(BuildEip3009AuthorizationTypedData(sol_req, *from, 1700000000u,
                                                  1700000300u, nonce)
                   .has_value());
}

}  // namespace brave_wallet
