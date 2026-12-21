/// Copyright 2025 North Pole Security, Inc.
///
/// Licensed under the Apache License, Version 2.0 (the "License");
/// you may not use this file except in compliance with the License.
/// You may obtain a copy of the License at
///
///     http://www.apache.org/licenses/LICENSE-2.0
///
/// Unless required by applicable law or agreed to in writing, software
/// distributed under the License is distributed on an "AS IS" BASIS,
/// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
/// See the License for the specific language governing permissions and
/// limitations under the License.

#ifndef SANTA_SANTASYNCSERVICE_SYNCV1_H
#define SANTA_SANTASYNCSERVICE_SYNCV1_H

#import <Foundation/Foundation.h>

#include <cstdint>
#include <optional>

#import "Source/common/SNTCommonEnums.h"
#include "sync/v1.pb.h"

@class MOLXPCConnection;
@class SNTFileAccessRule;
@class SNTNetworkFlowRule;
@class SNTSignal;
@class SNTStoredEvent;
@class SNTStoredExecutionEvent;
@class SNTStoredFileAccessEvent;
@class SNTSyncState;
struct RuleCounts;

namespace santa {

// The four rule hashes santad returns from databaseRulesHash.
struct RuleHashes {
  NSString* execution;
  NSString* fileAccess;
  NSString* networkFlow;
  NSString* signal;
};

// What a protocol family reads from a downloaded execution rule, beyond the fields all families
// share. When state is set, it replaces the state the shared code maps from the rule's policy.
struct RuleExtras {
  std::optional<SNTRuleState> state;
  int64_t ruleId = 0;
  NSString* seatbeltPolicy = nil;
};

// Disabling clang format because this is more readable with longer lines
// clang-format off
struct SyncV1Types {
  // Sync Phase Types
  using PreflightRequestT = ::santa::sync::v1::PreflightRequest;
  using PreflightResponseT = ::santa::sync::v1::PreflightResponse;
  using EventUploadRequestT = ::santa::sync::v1::EventUploadRequest;
  using EventUploadResponseT = ::santa::sync::v1::EventUploadResponse;
  using RuleDownloadRequestT = ::santa::sync::v1::RuleDownloadRequest;
  using RuleDownloadResponseT = ::santa::sync::v1::RuleDownloadResponse;
  using PostflightRequestT = ::santa::sync::v1::PostflightRequest;
  using PostflightResponseT = ::santa::sync::v1::PostflightResponse;

  // General Types
  using EntitlementInfoT = ::santa::sync::v1::EntitlementInfo;
  using EntitlementT = ::santa::sync::v1::Entitlement;
  using EventT = ::santa::sync::v1::Event;
  using FileAccessEventT = ::santa::sync::v1::FileAccessEvent;
  using RuleT = ::santa::sync::v1::Rule;
  using RemovableMediaPolicyT = ::santa::sync::v1::RemovableMediaPolicy;

  // Enum aliases
  using ClientMode = ::santa::sync::v1::ClientMode;
  static constexpr ClientMode UNKNOWN_CLIENT_MODE = ::santa::sync::v1::UNKNOWN_CLIENT_MODE;
  static constexpr ClientMode MONITOR = ::santa::sync::v1::MONITOR;
  static constexpr ClientMode LOCKDOWN = ::santa::sync::v1::LOCKDOWN;
  static constexpr ClientMode STANDALONE = ::santa::sync::v1::STANDALONE;

  using Decision = ::santa::sync::v1::Decision;
  static constexpr Decision DECISION_UNKNOWN = ::santa::sync::v1::DECISION_UNKNOWN;
  static constexpr Decision ALLOW_UNKNOWN = ::santa::sync::v1::ALLOW_UNKNOWN;
  static constexpr Decision ALLOW_BINARY = ::santa::sync::v1::ALLOW_BINARY;
  static constexpr Decision ALLOW_CERTIFICATE = ::santa::sync::v1::ALLOW_CERTIFICATE;
  static constexpr Decision ALLOW_SCOPE = ::santa::sync::v1::ALLOW_SCOPE;
  static constexpr Decision ALLOW_TEAMID = ::santa::sync::v1::ALLOW_TEAMID;
  static constexpr Decision ALLOW_SIGNINGID = ::santa::sync::v1::ALLOW_SIGNINGID;
  static constexpr Decision ALLOW_CDHASH = ::santa::sync::v1::ALLOW_CDHASH;
  static constexpr Decision BLOCK_UNKNOWN = ::santa::sync::v1::BLOCK_UNKNOWN;
  static constexpr Decision BLOCK_BINARY = ::santa::sync::v1::BLOCK_BINARY;
  static constexpr Decision BLOCK_CERTIFICATE = ::santa::sync::v1::BLOCK_CERTIFICATE;
  static constexpr Decision BLOCK_SCOPE = ::santa::sync::v1::BLOCK_SCOPE;
  static constexpr Decision BLOCK_TEAMID = ::santa::sync::v1::BLOCK_TEAMID;
  static constexpr Decision BLOCK_SIGNINGID = ::santa::sync::v1::BLOCK_SIGNINGID;
  static constexpr Decision BLOCK_CDHASH = ::santa::sync::v1::BLOCK_CDHASH;
  static constexpr Decision BLOCK_BINARY_MISMATCH = ::santa::sync::v1::BLOCK_BINARY_MISMATCH;
  static constexpr Decision BUNDLE_BINARY = ::santa::sync::v1::BUNDLE_BINARY;
  // v1 doesn't have CEL fallback decisions; fall back to UNKNOWN.
  static constexpr Decision ALLOW_CEL_FALLBACK = ::santa::sync::v1::ALLOW_UNKNOWN;
  static constexpr Decision BLOCK_CEL_FALLBACK = ::santa::sync::v1::BLOCK_UNKNOWN;
  static constexpr Decision ALLOW_PLATFORM = ::santa::sync::v1::ALLOW_PLATFORM;

  using FileAccessAction = ::santa::sync::v1::FileAccessAction;
  static constexpr FileAccessAction FILE_ACCESS_ACTION_UNSPECIFIED = ::santa::sync::v1::FILE_ACCESS_ACTION_UNSPECIFIED;
  static constexpr FileAccessAction NONE = ::santa::sync::v1::NONE;
  static constexpr FileAccessAction AUDIT_ONLY = ::santa::sync::v1::AUDIT_ONLY;
  static constexpr FileAccessAction DISABLE = ::santa::sync::v1::DISABLE;

  using FileAccessDecision = ::santa::sync::v1::FileAccessDecision;
  static constexpr FileAccessDecision FILE_ACCESS_DECISION_UNKNOWN = ::santa::sync::v1::FILE_ACCESS_DECISION_UNKNOWN;
  static constexpr FileAccessDecision FILE_ACCESS_DECISION_DENIED = ::santa::sync::v1::FILE_ACCESS_DECISION_DENIED;
  static constexpr FileAccessDecision FILE_ACCESS_DECISION_DENIED_INVALID_SIGNATURE = ::santa::sync::v1::FILE_ACCESS_DECISION_DENIED_INVALID_SIGNATURE;
  static constexpr FileAccessDecision FILE_ACCESS_DECISION_AUDIT_ONLY = ::santa::sync::v1::FILE_ACCESS_DECISION_AUDIT_ONLY;

  using Policy = ::santa::sync::v1::Policy;
  static constexpr Policy POLICY_UNKNOWN = ::santa::sync::v1::POLICY_UNKNOWN;
  static constexpr Policy ALLOWLIST = ::santa::sync::v1::ALLOWLIST;
  static constexpr Policy ALLOWLIST_COMPILER = ::santa::sync::v1::ALLOWLIST_COMPILER;
  static constexpr Policy BLOCKLIST = ::santa::sync::v1::BLOCKLIST;
  static constexpr Policy SILENT_BLOCKLIST = ::santa::sync::v1::SILENT_BLOCKLIST;
  static constexpr Policy SILENT_GUI_BLOCKLIST = ::santa::sync::v1::SILENT_GUI_BLOCKLIST;
  static constexpr Policy SILENT_TTY_BLOCKLIST = ::santa::sync::v1::SILENT_TTY_BLOCKLIST;
  static constexpr Policy REMOVE = ::santa::sync::v1::REMOVE;
  static constexpr Policy CEL = ::santa::sync::v1::CEL;

  using RuleType = ::santa::sync::v1::RuleType;
  static constexpr RuleType RULETYPE_UNKNOWN = ::santa::sync::v1::RULETYPE_UNKNOWN;
  static constexpr RuleType BINARY = ::santa::sync::v1::BINARY;
  static constexpr RuleType CERTIFICATE = ::santa::sync::v1::CERTIFICATE;
  static constexpr RuleType TEAMID = ::santa::sync::v1::TEAMID;
  static constexpr RuleType SIGNINGID = ::santa::sync::v1::SIGNINGID;
  static constexpr RuleType CDHASH = ::santa::sync::v1::CDHASH;

  using SigningStatus = ::santa::sync::v1::SigningStatus;
  static constexpr SigningStatus SIGNING_STATUS_UNSPECIFIED = ::santa::sync::v1::SIGNING_STATUS_UNSPECIFIED;
  static constexpr SigningStatus SIGNING_STATUS_UNSIGNED = ::santa::sync::v1::SIGNING_STATUS_UNSIGNED;
  static constexpr SigningStatus SIGNING_STATUS_INVALID = ::santa::sync::v1::SIGNING_STATUS_INVALID;
  static constexpr SigningStatus SIGNING_STATUS_ADHOC = ::santa::sync::v1::SIGNING_STATUS_ADHOC;
  static constexpr SigningStatus SIGNING_STATUS_DEVELOPMENT = ::santa::sync::v1::SIGNING_STATUS_DEVELOPMENT;
  static constexpr SigningStatus SIGNING_STATUS_PRODUCTION = ::santa::sync::v1::SIGNING_STATUS_PRODUCTION;

  using SyncType = ::santa::sync::v1::SyncType;
  static constexpr SyncType SYNC_TYPE_UNSPECIFIED = ::santa::sync::v1::SYNC_TYPE_UNSPECIFIED;
  static constexpr SyncType NORMAL = ::santa::sync::v1::NORMAL;
  static constexpr SyncType CLEAN = ::santa::sync::v1::CLEAN;
  static constexpr SyncType CLEAN_ALL = ::santa::sync::v1::CLEAN_ALL;
  static constexpr SyncType CLEAN_STANDALONE = ::santa::sync::v1::CLEAN_STANDALONE;
  static constexpr SyncType CLEAN_RULES = ::santa::sync::v1::CLEAN_RULES;
  static constexpr SyncType CLEAN_FILE_ACCESS_RULES = ::santa::sync::v1::CLEAN_FILE_ACCESS_RULES;
};
// clang-format on

// The sync v1 protocol family. Each sync stage is a template over a protocol family, which
// supplies the message types and the functions the stage calls at fixed points. The v1
// functions do nothing.
struct SyncV1 : SyncV1Types {
  static constexpr int kVersion = 1;
  static void ExtendPreflightRequest(PreflightRequestT* req, const ::RuleCounts& counts,
                                     const RuleHashes& hashes, MOLXPCConnection* daemonConn) {}
  static void HandlePreflightResponse(const PreflightResponseT& resp, SNTSyncState* syncState) {}
  static RuleExtras ExtrasForRule(const RuleT& rule) { return {}; }
  static void ConvertExtraRules(const RuleDownloadResponseT& response, SNTSyncState* syncState,
                                NSMutableArray<SNTFileAccessRule*>* fileAccessRules,
                                NSMutableArray<SNTNetworkFlowRule*>* networkRules,
                                NSMutableArray<SNTSignal*>* signals) {}
  static void ExtendEvent(EventT* e, SNTStoredExecutionEvent* event) {}
  static void ExtendEvent(FileAccessEventT* e, SNTStoredFileAccessEvent* event) {}
  static void AddOtherEvent(EventUploadRequestT* req, SNTStoredEvent* event,
                            google::protobuf::Arena* arena) {}
  static int ExtraEventCount(const EventUploadRequestT& req) { return 0; }
  static void ExtendPostflightRequest(PostflightRequestT* req, SNTSyncState* syncState,
                                      const RuleHashes& hashes) {}
};

}  // namespace santa

#endif  // SANTA_SANTASYNCSERVICE_SYNCV1_H
