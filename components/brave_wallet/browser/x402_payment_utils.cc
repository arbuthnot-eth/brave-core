/* Copyright (c) 2026 The Brave Authors. All rights reserved.
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this file,
 * You can obtain one at https://mozilla.org/MPL/2.0/. */

#include "brave/components/brave_wallet/browser/x402_payment_utils.h"

#include <algorithm>
#include <limits>
#include <utility>

#include "base/base64.h"
#include "base/containers/fixed_flat_map.h"
#include "base/json/json_reader.h"
#include "base/strings/string_number_conversions.h"
#include "base/strings/string_util.h"
#include "brave/components/brave_wallet/common/brave_wallet.mojom.h"
#include "brave/components/brave_wallet/common/hex_utils.h"
#include "brave/components/brave_wallet/common/solana_address.h"
#include "brave/components/brave_wallet/common/string_utils.h"
#include "url/gurl.h"

namespace brave_wallet {

namespace {

constexpr size_t kMaxMetadataStringLength = 256;
constexpr size_t kMaxTokenMetadataLength = 128;

// Canonical CAIP-2 identifiers for Solana clusters.
constexpr std::string_view kCaip2SolanaMainnet =
    "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
constexpr std::string_view kCaip2SolanaDevnet =
    "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1";

struct SupportedNetwork {
  mojom::CoinType coin;
  std::string_view canonical_caip2;
  std::string_view brave_chain_id;
  std::optional<uint64_t> evm_chain_id;
};

constexpr auto kCaip2Networks = base::MakeFixedFlatMap<std::string_view,
                                                       SupportedNetwork>({
    {"eip155:1",
     {mojom::CoinType::ETH, "eip155:1", mojom::kMainnetChainId, 1u}},
    {"eip155:10",
     {mojom::CoinType::ETH, "eip155:10", mojom::kOptimismMainnetChainId, 10u}},
    {"eip155:11155111",
     {mojom::CoinType::ETH, "eip155:11155111", mojom::kSepoliaChainId,
      11155111u}},
    {"eip155:137",
     {mojom::CoinType::ETH, "eip155:137", mojom::kPolygonMainnetChainId, 137u}},
    {"eip155:42161",
     {mojom::CoinType::ETH, "eip155:42161", mojom::kArbitrumMainnetChainId,
      42161u}},
    {"eip155:8453",
     {mojom::CoinType::ETH, "eip155:8453", mojom::kBaseMainnetChainId, 8453u}},
    {"eip155:84532",
     {mojom::CoinType::ETH, "eip155:84532", mojom::kBaseSepoliaTestnetChainId,
      84532u}},
    {kCaip2SolanaMainnet,
     {mojom::CoinType::SOL, kCaip2SolanaMainnet, mojom::kSolanaMainnet,
      std::nullopt}},
    {kCaip2SolanaDevnet,
     {mojom::CoinType::SOL, kCaip2SolanaDevnet, mojom::kSolanaDevnet,
      std::nullopt}},
});

// Legacy x402 v1 short network aliases mapped to canonical CAIP-2 identifiers.
constexpr auto kV1NetworkAliases =
    base::MakeFixedFlatMap<std::string_view, std::string_view>({
        {"arbitrum", "eip155:42161"},
        {"base", "eip155:8453"},
        {"base-sepolia", "eip155:84532"},
        {"ethereum", "eip155:1"},
        {"optimism", "eip155:10"},
        {"polygon", "eip155:137"},
        {"sepolia", "eip155:11155111"},
        {"solana", kCaip2SolanaMainnet},
        {"solana-devnet", kCaip2SolanaDevnet},
    });

std::optional<SupportedNetwork> ResolveNetwork(std::string_view raw_network,
                                               uint32_t x402_version) {
  if (auto it = kCaip2Networks.find(raw_network); it != kCaip2Networks.end()) {
    return it->second;
  }

  // Only x402 v1 allows short human-readable network names; v2 requires CAIP-2.
  if (x402_version == 1) {
    if (auto alias_it = kV1NetworkAliases.find(raw_network);
        alias_it != kV1NetworkAliases.end()) {
      auto it = kCaip2Networks.find(alias_it->second);
      if (it != kCaip2Networks.end()) {
        return it->second;
      }
    }
  }

  return std::nullopt;
}

bool IsStrictAsciiDigits(std::string_view value) {
  if (value.empty()) {
    return false;
  }
  return std::ranges::all_of(value, [](unsigned char c) {
    return base::IsAsciiDigit(static_cast<char>(c));
  });
}

base::expected<uint256_t, X402ParseError> ParseStrictDecimalAmount(
    std::string_view amount_str) {
  if (!IsStrictAsciiDigits(amount_str)) {
    return base::unexpected(X402ParseError::kInvalidAmount);
  }
  auto parsed = Base10ValueToUint256(amount_str);
  if (!parsed) {
    return base::unexpected(X402ParseError::kInvalidAmount);
  }
  if (*parsed == 0u) {
    return base::unexpected(X402ParseError::kZeroAmount);
  }
  return *parsed;
}

std::optional<uint64_t> ParsePositiveIntField(const base::DictValue& dict,
                                              std::string_view key) {
  const base::Value* value = dict.Find(key);
  if (!value || !value->is_int()) {
    return std::nullopt;
  }
  const int int_val = value->GetInt();
  if (int_val <= 0) {
    return std::nullopt;
  }
  return static_cast<uint64_t>(int_val);
}

// Entries failing with these errors are well-formed offers we don't implement.
bool IsUnsupportedOfferError(X402ParseError error) {
  switch (error) {
    case X402ParseError::kUnsupportedScheme:
    case X402ParseError::kUnsupportedNetwork:
    case X402ParseError::kUnsupportedAssetTransferMethod:
    case X402ParseError::kUnsupportedPaymentFlow:
      return true;
    default:
      return false;
  }
}

// Checks the protocol-reserved `extra` keys. An omitted key means the default,
// which is the only value supported for either key.
base::expected<void, X402ParseError> CheckReservedExtraKeys(
    const base::DictValue& extra,
    mojom::CoinType coin) {
  if (const base::Value* method_val = extra.Find("assetTransferMethod")) {
    const std::string* method = method_val->GetIfString();
    if (!method) {
      return base::unexpected(X402ParseError::kInvalidJson);
    }
    if (coin != mojom::CoinType::ETH ||
        *method != kX402AssetTransferMethodEip3009) {
      return base::unexpected(X402ParseError::kUnsupportedAssetTransferMethod);
    }
  }
  if (const base::Value* flow_val = extra.Find("paymentFlow")) {
    const std::string* flow = flow_val->GetIfString();
    if (!flow) {
      return base::unexpected(X402ParseError::kInvalidJson);
    }
    if (*flow != kX402PaymentFlowAuthorization) {
      return base::unexpected(X402ParseError::kUnsupportedPaymentFlow);
    }
  }
  return base::ok();
}

bool IsValidResourceUrl(std::string_view resource) {
  if (resource.empty() || resource.size() > 2048) {
    return false;
  }
  const GURL url(resource);
  return url.is_valid() && url.SchemeIsHTTPOrHTTPS();
}

base::DictValue MakeTypedDataField(std::string_view name,
                                   std::string_view type) {
  base::DictValue field;
  field.Set("name", name);
  field.Set("type", type);
  return field;
}

base::expected<X402PaymentRequirements, X402ParseError> ParseRequirementEntry(
    const base::DictValue& entry,
    uint32_t x402_version,
    std::string_view envelope_resource,
    std::string_view envelope_description,
    std::string_view envelope_mime_type) {
  const std::string* scheme = entry.FindString("scheme");
  if (!scheme || *scheme != kX402SchemeExact) {
    return base::unexpected(X402ParseError::kUnsupportedScheme);
  }

  const std::string* network_str = entry.FindString("network");
  if (!network_str) {
    return base::unexpected(X402ParseError::kUnsupportedNetwork);
  }
  const auto network = ResolveNetwork(*network_str, x402_version);
  if (!network) {
    return base::unexpected(X402ParseError::kUnsupportedNetwork);
  }

  const base::DictValue* extra = nullptr;
  if (const base::Value* extra_val = entry.Find("extra")) {
    extra = extra_val->GetIfDict();
    if (!extra) {
      return base::unexpected(X402ParseError::kInvalidJson);
    }
    // Checked before the remaining fields, whose format may depend on them.
    if (auto supported = CheckReservedExtraKeys(*extra, network->coin);
        !supported.has_value()) {
      return base::unexpected(supported.error());
    }
  }

  // v1 uses `maxAmountRequired`; v2 uses `amount`. Reject conflicting dual
  // fields to prevent parser differentials between browser and facilitator.
  const std::string* max_amount_field = entry.FindString("maxAmountRequired");
  const std::string* amount_field = entry.FindString("amount");
  const base::Value* raw_max_amount = entry.Find("maxAmountRequired");
  const base::Value* raw_amount = entry.Find("amount");

  if ((raw_max_amount && !max_amount_field) || (raw_amount && !amount_field)) {
    return base::unexpected(X402ParseError::kInvalidAmount);
  }

  std::string_view amount_str;
  if (max_amount_field && amount_field) {
    if (*max_amount_field != *amount_field) {
      return base::unexpected(X402ParseError::kInvalidAmount);
    }
    amount_str = *amount_field;
  } else if (x402_version == 1 && max_amount_field) {
    amount_str = *max_amount_field;
  } else if (x402_version == 2 && amount_field) {
    amount_str = *amount_field;
  } else if (max_amount_field) {
    amount_str = *max_amount_field;
  } else if (amount_field) {
    amount_str = *amount_field;
  } else {
    return base::unexpected(X402ParseError::kInvalidAmount);
  }

  auto parsed_amount = ParseStrictDecimalAmount(amount_str);
  if (!parsed_amount.has_value()) {
    return base::unexpected(parsed_amount.error());
  }

  const auto timeout = ParsePositiveIntField(entry, "maxTimeoutSeconds");
  if (!timeout || *timeout > kX402AbsoluteMaxTimeoutSeconds) {
    return base::unexpected(X402ParseError::kTimeoutOutOfBounds);
  }

  const std::string* pay_to_str = entry.FindString("payTo");
  if (!pay_to_str) {
    return base::unexpected(X402ParseError::kInvalidPayTo);
  }

  const std::string* asset_str = entry.FindString("asset");
  if (!asset_str) {
    return base::unexpected(X402ParseError::kInvalidAsset);
  }

  X402PaymentRequirements req;
  req.x402_version = x402_version;
  req.coin = network->coin;
  req.scheme = *scheme;
  req.network = std::string(network->canonical_caip2);
  req.chain_id = std::string(network->brave_chain_id);
  req.evm_chain_id = network->evm_chain_id;
  req.max_amount_required = *parsed_amount;
  req.max_timeout_seconds = *timeout;

  if (network->coin == mojom::CoinType::ETH) {
    auto pay_to_eth = EthAddress::From0xHex(*pay_to_str);
    if (!pay_to_eth || pay_to_eth->IsZeroAddress()) {
      return base::unexpected(X402ParseError::kInvalidPayTo);
    }
    auto asset_eth = EthAddress::From0xHex(*asset_str);
    if (!asset_eth || asset_eth->IsZeroAddress()) {
      return base::unexpected(X402ParseError::kInvalidAsset);
    }
    req.pay_to = pay_to_eth->ToChecksumAddress();
    req.pay_to_eth_address = *pay_to_eth;
    req.asset = asset_eth->ToChecksumAddress();
    req.asset_eth_address = *asset_eth;
  } else if (network->coin == mojom::CoinType::SOL) {
    auto pay_to_sol = SolanaAddress::FromBase58(*pay_to_str);
    if (!pay_to_sol || *pay_to_sol == SolanaAddress::ZeroAddress()) {
      return base::unexpected(X402ParseError::kInvalidPayTo);
    }
    auto asset_sol = SolanaAddress::FromBase58(*asset_str);
    if (!asset_sol || *asset_sol == SolanaAddress::ZeroAddress()) {
      return base::unexpected(X402ParseError::kInvalidAsset);
    }
    req.pay_to = pay_to_sol->ToBase58();
    req.asset = asset_sol->ToBase58();
  } else {
    return base::unexpected(X402ParseError::kUnsupportedNetwork);
  }

  // Resource URL may be per-entry (v1) or on the envelope `resource` object
  // (v2).
  std::string_view resource_url = envelope_resource;
  if (const base::Value* entry_resource_val = entry.Find("resource")) {
    const std::string* entry_resource = entry_resource_val->GetIfString();
    if (!entry_resource) {
      return base::unexpected(X402ParseError::kInvalidJson);
    }
    resource_url = *entry_resource;
  }
  if (!IsValidResourceUrl(resource_url)) {
    return base::unexpected(X402ParseError::kInvalidJson);
  }
  req.resource = std::string(resource_url);

  // Display-only metadata has no length limit in the spec, so an oversized
  // value is dropped rather than failing the payment.
  if (const std::string* desc = entry.FindString("description")) {
    if (desc->size() <= kMaxMetadataStringLength) {
      req.description = *desc;
    }
  } else if (!envelope_description.empty()) {
    req.description = std::string(envelope_description);
  }

  if (const std::string* mime = entry.FindString("mimeType")) {
    if (mime->size() <= kMaxMetadataStringLength) {
      req.mime_type = *mime;
    }
  } else if (!envelope_mime_type.empty()) {
    req.mime_type = std::string(envelope_mime_type);
  }

  if (extra) {
    if (const base::Value* name_val = extra->Find("name")) {
      const std::string* name = name_val->GetIfString();
      if (!name || name->empty() || name->size() > kMaxTokenMetadataLength) {
        return base::unexpected(X402ParseError::kInvalidJson);
      }
      req.token_name = *name;
    }
    if (const base::Value* version_val = extra->Find("version")) {
      const std::string* version = version_val->GetIfString();
      if (!version || version->empty() ||
          version->size() > kMaxTokenMetadataLength) {
        return base::unexpected(X402ParseError::kInvalidJson);
      }
      req.token_version = *version;
    }
  }

  return req;
}

}  // namespace

X402PaymentRequirements::X402PaymentRequirements() = default;
X402PaymentRequirements::~X402PaymentRequirements() = default;
X402PaymentRequirements::X402PaymentRequirements(
    const X402PaymentRequirements&) = default;
X402PaymentRequirements& X402PaymentRequirements::operator=(
    const X402PaymentRequirements&) = default;
X402PaymentRequirements::X402PaymentRequirements(X402PaymentRequirements&&) =
    default;
X402PaymentRequirements& X402PaymentRequirements::operator=(
    X402PaymentRequirements&&) = default;

base::expected<std::vector<X402PaymentRequirements>, X402ParseError>
ParseX402PaymentRequiredHeader(std::string_view header_value) {
  if (header_value.size() > kX402MaxHeaderBytes) {
    return base::unexpected(X402ParseError::kInvalidJson);
  }

  const std::string_view trimmed =
      base::TrimWhitespaceASCII(header_value, base::TRIM_ALL);
  if (trimmed.empty()) {
    return base::unexpected(X402ParseError::kInvalidBase64);
  }

  std::string decoded_json;
  std::string_view json_payload;
  if (trimmed.front() == '{') {
    json_payload = trimmed;
  } else {
    if (!base::Base64Decode(trimmed, &decoded_json,
                            base::Base64DecodePolicy::kStrict)) {
      return base::unexpected(X402ParseError::kInvalidBase64);
    }
    json_payload = decoded_json;
  }

  std::optional<base::DictValue> root =
      base::JSONReader::ReadDict(json_payload, base::JSON_PARSE_RFC);
  if (!root) {
    return base::unexpected(X402ParseError::kInvalidJson);
  }

  const base::Value* version_val = root->Find("x402Version");
  if (!version_val || !version_val->is_int()) {
    return base::unexpected(X402ParseError::kUnsupportedVersion);
  }
  const int version = version_val->GetInt();
  if (version != 1 && version != 2) {
    return base::unexpected(X402ParseError::kUnsupportedVersion);
  }

  // Optional v2 top-level `resource` object: { "url", "description", "mimeType"
  // }.
  std::string envelope_resource;
  std::string envelope_description;
  std::string envelope_mime_type;
  if (const base::Value* resource_val = root->Find("resource")) {
    if (const base::DictValue* resource_dict = resource_val->GetIfDict()) {
      const std::string* url = resource_dict->FindString("url");
      if (!url || !IsValidResourceUrl(*url)) {
        return base::unexpected(X402ParseError::kInvalidJson);
      }
      envelope_resource = *url;
      if (const std::string* desc = resource_dict->FindString("description")) {
        if (desc->size() <= kMaxMetadataStringLength) {
          envelope_description = *desc;
        }
      }
      if (const std::string* mime = resource_dict->FindString("mimeType")) {
        if (mime->size() <= kMaxMetadataStringLength) {
          envelope_mime_type = *mime;
        }
      }
    } else if (const std::string* resource_str = resource_val->GetIfString()) {
      if (!IsValidResourceUrl(*resource_str)) {
        return base::unexpected(X402ParseError::kInvalidJson);
      }
      envelope_resource = *resource_str;
    } else {
      return base::unexpected(X402ParseError::kInvalidJson);
    }
  }

  const base::ListValue* accepts = root->FindList("accepts");
  if (!accepts || accepts->empty() ||
      accepts->size() > kX402MaxAcceptsEntries) {
    return base::unexpected(X402ParseError::kInvalidJson);
  }

  std::vector<X402PaymentRequirements> requirements;
  requirements.reserve(accepts->size());
  std::optional<X402ParseError> first_unsupported_error;

  for (const base::Value& item : *accepts) {
    const base::DictValue* entry = item.GetIfDict();
    if (!entry) {
      return base::unexpected(X402ParseError::kInvalidJson);
    }
    auto parsed = ParseRequirementEntry(*entry, static_cast<uint32_t>(version),
                                        envelope_resource, envelope_description,
                                        envelope_mime_type);
    if (!parsed.has_value()) {
      if (!IsUnsupportedOfferError(parsed.error())) {
        return base::unexpected(parsed.error());
      }
      if (!first_unsupported_error) {
        first_unsupported_error = parsed.error();
      }
      continue;
    }
    requirements.push_back(std::move(*parsed));
  }

  if (requirements.empty()) {
    return base::unexpected(*first_unsupported_error);
  }

  return requirements;
}

base::expected<void, X402ParseError> ValidateX402PaymentPolicy(
    const X402PaymentRequirements& req,
    const X402SpendCap& spend_cap,
    uint64_t max_allowed_timeout_seconds) {
  if (req.scheme != kX402SchemeExact) {
    return base::unexpected(X402ParseError::kUnsupportedScheme);
  }

  if (req.max_amount_required == 0u) {
    return base::unexpected(X402ParseError::kZeroAmount);
  }

  // `asset` is chosen by the server, so the cap must not apply to a token with
  // different decimals or value.
  if (req.chain_id != spend_cap.chain_id || req.asset != spend_cap.asset) {
    return base::unexpected(X402ParseError::kAssetNotAllowed);
  }

  if (spend_cap.max_amount == 0u ||
      req.max_amount_required > spend_cap.max_amount) {
    return base::unexpected(X402ParseError::kExceedsOriginSpendCap);
  }

  if (max_allowed_timeout_seconds == 0u || req.max_timeout_seconds == 0u ||
      req.max_timeout_seconds > max_allowed_timeout_seconds ||
      req.max_timeout_seconds > kX402AbsoluteMaxTimeoutSeconds) {
    return base::unexpected(X402ParseError::kTimeoutOutOfBounds);
  }

  if (req.coin == mojom::CoinType::ETH) {
    if (!req.evm_chain_id || *req.evm_chain_id == 0u) {
      return base::unexpected(X402ParseError::kUnsupportedNetwork);
    }
    if (!req.pay_to_eth_address || req.pay_to_eth_address->IsZeroAddress()) {
      return base::unexpected(X402ParseError::kInvalidPayTo);
    }
    if (!req.asset_eth_address || req.asset_eth_address->IsZeroAddress()) {
      return base::unexpected(X402ParseError::kInvalidAsset);
    }
  } else if (req.coin == mojom::CoinType::SOL) {
    auto pay_to_sol = SolanaAddress::FromBase58(req.pay_to);
    if (!pay_to_sol || *pay_to_sol == SolanaAddress::ZeroAddress()) {
      return base::unexpected(X402ParseError::kInvalidPayTo);
    }
    auto asset_sol = SolanaAddress::FromBase58(req.asset);
    if (!asset_sol || *asset_sol == SolanaAddress::ZeroAddress()) {
      return base::unexpected(X402ParseError::kInvalidAsset);
    }
  } else {
    return base::unexpected(X402ParseError::kUnsupportedNetwork);
  }

  return base::ok();
}

std::optional<base::DictValue> BuildEip3009AuthorizationTypedData(
    const X402PaymentRequirements& req,
    const EthAddress& from,
    uint64_t valid_after,
    uint64_t valid_before,
    base::span<const uint8_t, kX402Eip3009NonceLength> nonce) {
  if (req.coin != mojom::CoinType::ETH || !req.evm_chain_id ||
      *req.evm_chain_id == 0u) {
    return std::nullopt;
  }

  if (from.IsZeroAddress() || !req.pay_to_eth_address ||
      req.pay_to_eth_address->IsZeroAddress() || !req.asset_eth_address ||
      req.asset_eth_address->IsZeroAddress()) {
    return std::nullopt;
  }

  if (req.max_amount_required == 0u || req.token_name.empty() ||
      req.token_version.empty() || valid_before <= valid_after) {
    return std::nullopt;
  }

  base::ListValue eip712_domain_type;
  eip712_domain_type.Append(MakeTypedDataField("name", "string"));
  eip712_domain_type.Append(MakeTypedDataField("version", "string"));
  eip712_domain_type.Append(MakeTypedDataField("chainId", "uint256"));
  eip712_domain_type.Append(MakeTypedDataField("verifyingContract", "address"));

  base::ListValue transfer_auth_type;
  transfer_auth_type.Append(MakeTypedDataField("from", "address"));
  transfer_auth_type.Append(MakeTypedDataField("to", "address"));
  transfer_auth_type.Append(MakeTypedDataField("value", "uint256"));
  transfer_auth_type.Append(MakeTypedDataField("validAfter", "uint256"));
  transfer_auth_type.Append(MakeTypedDataField("validBefore", "uint256"));
  transfer_auth_type.Append(MakeTypedDataField("nonce", "bytes32"));

  base::DictValue types;
  types.Set("EIP712Domain", std::move(eip712_domain_type));
  types.Set("TransferWithAuthorization", std::move(transfer_auth_type));

  base::DictValue domain;
  domain.Set("name", req.token_name);
  domain.Set("version", req.token_version);
  if (*req.evm_chain_id <=
      static_cast<uint64_t>(std::numeric_limits<int>::max())) {
    domain.Set("chainId", static_cast<int>(*req.evm_chain_id));
  } else {
    domain.Set("chainId", base::NumberToString(*req.evm_chain_id));
  }
  domain.Set("verifyingContract", req.asset_eth_address->ToChecksumAddress());

  base::DictValue message;
  message.Set("from", from.ToChecksumAddress());
  message.Set("to", req.pay_to_eth_address->ToChecksumAddress());
  message.Set("value", Uint256ValueToBase10(req.max_amount_required));
  message.Set("validAfter", base::NumberToString(valid_after));
  message.Set("validBefore", base::NumberToString(valid_before));
  message.Set("nonce", ToHex(nonce));

  base::DictValue typed_data;
  typed_data.Set("types", std::move(types));
  typed_data.Set("primaryType", "TransferWithAuthorization");
  typed_data.Set("domain", std::move(domain));
  typed_data.Set("message", std::move(message));
  return typed_data;
}

}  // namespace brave_wallet
