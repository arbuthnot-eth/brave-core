/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#ifndef BRAVE_COMPONENTS_BRAVE_WALLET_BROWSER_X402_PAYMENT_UTILS_H_
#define BRAVE_COMPONENTS_BRAVE_WALLET_BROWSER_X402_PAYMENT_UTILS_H_

#include <stddef.h>
#include <stdint.h>

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "base/containers/span.h"
#include "base/types/expected.h"
#include "base/values.h"
#include "brave/components/brave_wallet/common/brave_wallet_types.h"
#include "brave/components/brave_wallet/common/eth_address.h"

namespace brave_wallet {

// Hard upper bounds to defend browser-process parsing against malicious 402
// headers and JSON payloads.
inline constexpr size_t kX402MaxHeaderBytes = 64 * 1024;
inline constexpr size_t kX402MaxAcceptsEntries = 16;
inline constexpr uint64_t kX402AbsoluteMaxTimeoutSeconds = 3600;
inline constexpr size_t kX402Eip3009NonceLength = 32;

inline constexpr char kX402SchemeExact[] = "exact";
inline constexpr char kX402AssetTransferMethodEip3009[] = "eip3009";
inline constexpr char kX402PaymentFlowAuthorization[] = "authorization";

enum class X402ParseError {
  kInvalidBase64,
  kInvalidJson,
  kUnsupportedVersion,
  kUnsupportedScheme,
  kUnsupportedNetwork,
  kUnsupportedAssetTransferMethod,
  kUnsupportedPaymentFlow,
  kInvalidPayTo,
  kInvalidAsset,
  kInvalidAmount,
  kZeroAmount,
  kTimeoutOutOfBounds,
  kAssetNotAllowed,
  kExceedsOriginSpendCap,
};

struct X402PaymentRequirements {
  X402PaymentRequirements();
  ~X402PaymentRequirements();
  X402PaymentRequirements(const X402PaymentRequirements&);
  X402PaymentRequirements& operator=(const X402PaymentRequirements&);
  X402PaymentRequirements(X402PaymentRequirements&&);
  X402PaymentRequirements& operator=(X402PaymentRequirements&&);

  bool operator==(const X402PaymentRequirements&) const = default;

  // Protocol version from the x402 envelope (1 or 2).
  uint32_t x402_version = 0;

  // Brave Wallet coin type and canonical chain_id mapped from `network`
  // (e.g., CAIP-2 "eip155:8453" -> mojom::CoinType::ETH + "0x2105",
  // "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" -> mojom::CoinType::SOL +
  // "0x65").
  mojom::CoinType coin = mojom::CoinType::ETH;
  std::string scheme;
  std::string network;
  std::string chain_id;
  std::optional<uint64_t> evm_chain_id;

  // Required payment amount in the asset's atomic base units (e.g., 6-decimal
  // USDC units).
  uint256_t max_amount_required{0u};

  // HTTP(S) resource URL protected by the 402 challenge and optional metadata.
  std::string resource;
  std::string description;
  std::string mime_type;

  // Normalized payee address (EIP-55 checksummed for EVM, Base58 for Solana).
  std::string pay_to;
  std::optional<EthAddress> pay_to_eth_address;

  // Normalized asset contract/mint address (EIP-55 for EVM, Base58 for Solana).
  std::string asset;
  std::optional<EthAddress> asset_eth_address;

  // Upper bound on payment authorization validity advertised by the server.
  uint64_t max_timeout_seconds = 0;

  // Optional EIP-712 domain metadata from `extra.name` and `extra.version`
  // (required for EVM EIP-3009 signing, e.g., "USD Coin" / "2").
  std::string token_name;
  std::string token_version;
};

// Per-payment limit an origin has been granted for a single asset. Atomic units
// are only meaningful for a known token, so a limit always names its asset.
struct X402SpendCap {
  // Brave Wallet chain_id, e.g. "0x2105".
  std::string chain_id;
  // Asset in the normalized form used by `X402PaymentRequirements::asset`.
  std::string asset;
  uint256_t max_amount{0u};
};

// Parses an HTTP 402 `PAYMENT-REQUIRED` header (strict Base64-encoded JSON per
// x402 v1/v2) or a raw JSON 402 response body into strictly validated payment
// requirements. Entries offering a scheme, network, asset transfer method or
// payment flow that is not implemented are skipped, as the x402 spec
// recommends. If no entry is supported, the first entry's error is returned. A
// malformed entry that is otherwise supported rejects the whole challenge.
base::expected<std::vector<X402PaymentRequirements>, X402ParseError>
ParseX402PaymentRequiredHeader(std::string_view header_value);

// Validates a parsed payment requirement against Brave Pay browser-process
// safety policies (per-asset spend cap, timeout ceiling, non-zero invariants).
base::expected<void, X402ParseError> ValidateX402PaymentPolicy(
    const X402PaymentRequirements& req,
    const X402SpendCap& spend_cap,
    uint64_t max_allowed_timeout_seconds);

// Constructs a canonical EIP-712 v4 `TransferWithAuthorization` (EIP-3009)
// typed-data dictionary compatible with Brave Wallet's
// `ParseEthSignTypedDataParams` / `eth_signTypedData_v4` pipeline.
// Returns std::nullopt if `req` is not a valid EVM requirement, `from` is the
// zero address, EIP-712 token metadata is missing, or `valid_before <=
// valid_after`.
std::optional<base::DictValue> BuildEip3009AuthorizationTypedData(
    const X402PaymentRequirements& req,
    const EthAddress& from,
    uint64_t valid_after,
    uint64_t valid_before,
    base::span<const uint8_t, kX402Eip3009NonceLength> nonce);

}  // namespace brave_wallet

#endif  // BRAVE_COMPONENTS_BRAVE_WALLET_BROWSER_X402_PAYMENT_UTILS_H_
