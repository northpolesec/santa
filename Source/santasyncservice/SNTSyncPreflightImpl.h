/// Copyright 2015 Google Inc. All rights reserved.
/// Copyright 2024 North Pole Security, Inc.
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

#ifndef SANTA_SANTASYNCSERVICE_SNTSYNCPREFLIGHTIMPL_H
#define SANTA_SANTASYNCSERVICE_SNTSYNCPREFLIGHTIMPL_H

#include <string>

#import "Source/common/MOLXPCConnection.h"
#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTLogging.h"
#import "Source/common/SNTSIPStatus.h"
#import "Source/common/SNTSyncConstants.h"
#import "Source/common/SNTSystemInfo.h"
#import "Source/common/SNTXPCControlInterface.h"
#import "Source/common/String.h"
#import "Source/santasyncservice/SNTSyncConfigBundle.h"
#import "Source/santasyncservice/SNTSyncLogging.h"
#import "Source/santasyncservice/SNTSyncPreflight.h"
#import "Source/santasyncservice/SNTSyncState.h"
#include "Source/santasyncservice/SyncV1.h"
#include "google/protobuf/arena.h"

// Ignoring warning regarding deprecated declarations because of large number of
// reported issues due to checking deprecated proto fields.
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"

/*
Clean Sync Implementation Notes

The clean sync implementation seems a bit complex at first glance, but boils
down to the following rules:

1. If the server says to do a "CLEAN" sync, a "CLEAN" sync is performed, unless the
   client specified a "CLEAN_ALL" sync, in which case "CLEAN_ALL" is performed.
2. If the server responded that it is performing a "CLEAN_ALL" sync, a "CLEAN_ALL" is performed.
3. All other server responses result in a "NORMAL" sync.

The following table expands upon the above logic to list most of the permutations:
+-------------------+---------------------+--------------------+---------------------+
| Client Sync State | Clean Sync Request? | Server Response    | Sync Type Performed |
+ ----------------- + ------------------- + ------------------ + ------------------- +
| NORMAL            | No                  | NORMAL OR <empty>  | NORMAL              |
| NORMAL            | No                  | CLEAN              | CLEAN               |
| NORMAL            | No                  | CLEAN_ALL          | CLEAN_ALL           |
| NORMAL            | No                  | clean_sync (dep)   | CLEAN               |
| NORMAL            | Yes                 | New AND Dep Key    | Dep key ignored     |
| CLEAN             | Yes                 | NORMAL OR <empty>  | NORMAL              |
| CLEAN             | Yes                 | CLEAN              | CLEAN               |
| CLEAN             | Yes                 | CLEAN_ALL          | CLEAN_ALL           |
| CLEAN             | Yes                 | clean_sync (dep)   | CLEAN               |
| CLEAN             | Yes                 | New AND Dep Key    | Dep key ignored     |
| CLEAN_ALL         | Yes                 | NORMAL OR <empty>  | NORMAL              |
| CLEAN_ALL         | Yes                 | CLEAN              | CLEAN_ALL           |
| CLEAN_ALL         | Yes                 | CLEAN_ALL          | CLEAN_ALL           |
| CLEAN_ALL         | Yes                 | clean_sync (dep)   | CLEAN_ALL           |
| CLEAN_ALL         | Yes                 | New AND Dep Key    | Dep key ignored     |
+-------------------+---------------------+--------------------+---------------------+
*/

namespace santa {

inline NSString* SyncTypeName(SNTSyncType syncType) {
  switch (syncType) {
    case SNTSyncTypeNormal: return @"normal";
    case SNTSyncTypeClean: return @"clean";
    case SNTSyncTypeCleanAll: return @"clean all";
    default: return @"unknown";
  }
}

template <typename P>
BOOL Preflight(SNTSyncPreflight* self, SNTSyncType requestSyncType) {
  google::protobuf::Arena arena;
  auto req = google::protobuf::Arena::Create<typename P::PreflightRequestT>(&arena);
  id<SNTDaemonControlXPC> rop = [self.daemonConn synchronousRemoteObjectProxy];

  req->set_machine_id(NSStringToUTF8String(self.syncState.machineID));
  req->set_serial_number(NSStringToUTF8String([SNTSystemInfo serialNumber]));
  req->set_hostname(NSStringToUTF8String([SNTSystemInfo longHostname]));
  req->set_os_version(NSStringToUTF8String([SNTSystemInfo osVersion]));
  req->set_os_build(NSStringToUTF8String([SNTSystemInfo osBuild]));
  req->set_model_identifier(NSStringToUTF8String([SNTSystemInfo modelIdentifier]));
  req->set_santa_version(NSStringToUTF8String([SNTSystemInfo santaFullVersion]));
  req->set_primary_user(NSStringToUTF8String(self.syncState.machineOwner));
  if (self.syncState.machineOwnerGroups.count) {
    google::protobuf::RepeatedPtrField<std::string>* groups = req->mutable_primary_user_groups();
    for (NSString* group in self.syncState.machineOwnerGroups) {
      groups->Add(NSStringToUTF8String(group));
    }
  }
  req->set_sip_status([SNTSIPStatus currentStatus]);

  if (self.syncState.pushNotificationsToken) {
    req->set_push_notification_token(NSStringToUTF8String(self.syncState.pushNotificationsToken));
  }
  if (self.syncState.pushNotificationSync) {
    req->set_push_notification_sync(true);
  }

  __block struct RuleCounts ruleCounts = {};
  [rop databaseRuleCounts:^(struct RuleCounts counts) {
    ruleCounts = counts;
    req->set_binary_rule_count(static_cast<uint32_t>(counts.binary));
    req->set_certificate_rule_count(static_cast<uint32_t>(counts.certificate));
    req->set_compiler_rule_count(static_cast<uint32_t>(counts.compiler));
    req->set_transitive_rule_count(static_cast<uint32_t>(counts.transitive));
    req->set_teamid_rule_count(static_cast<uint32_t>(counts.teamID));
    req->set_signingid_rule_count(static_cast<uint32_t>(counts.signingID));
    req->set_cdhash_rule_count(static_cast<uint32_t>(counts.cdhash));
  }];

  __block RuleHashes hashes;
  [rop databaseRulesHash:^(NSString* execRulesHash, NSString* faaRulesHash, NSString* nfRulesHash,
                           NSString* signalRulesHash) {
    hashes = {execRulesHash, faaRulesHash, nfRulesHash, signalRulesHash};
    req->set_rules_hash(NSStringToUTF8String(execRulesHash));
  }];

  [rop clientMode:^(SNTClientMode cm) {
    switch (cm) {
      case SNTClientModeMonitor: req->set_client_mode(P::MONITOR); break;
      case SNTClientModeLockdown: req->set_client_mode(P::LOCKDOWN); break;
      case SNTClientModeStandalone: req->set_client_mode(P::STANDALONE); break;
      default: break;
    }
  }];

  P::ExtendPreflightRequest(req, ruleCounts, hashes, self.daemonConn);

  // If user requested it or we've never had a successful sync, try from a clean slate.
  if (requestSyncType == SNTSyncTypeClean || requestSyncType == SNTSyncTypeCleanAll) {
    SLOGD(@"%@ sync requested by client",
          (requestSyncType == SNTSyncTypeCleanAll) ? @"Clean All" : @"Clean");
    req->set_request_clean_sync(true);
  }

  typename P::PreflightResponseT resp;
  NSError* err = [self performRequest:[self requestWithMessage:req] intoMessage:&resp timeout:30];

  if (err) {
    SLOGE(@"Failed preflight request: %@", err);
    return NO;
  }

  if (resp.has_enable_bundles()) {
    self.syncState.enableBundles = @(resp.enable_bundles());
  } else if (resp.has_deprecated_bundles_enabled()) {
    self.syncState.enableBundles = @(resp.deprecated_bundles_enabled());
  }

  if (resp.has_enable_transitive_rules()) {
    self.syncState.enableTransitiveRules = @(resp.enable_transitive_rules());
  } else if (resp.has_deprecated_enabled_transitive_whitelisting()) {
    self.syncState.enableTransitiveRules = @(resp.deprecated_enabled_transitive_whitelisting());
  } else if (resp.has_deprecated_transitive_whitelisting_enabled()) {
    self.syncState.enableTransitiveRules = @(resp.deprecated_transitive_whitelisting_enabled());
  }

  if (resp.has_enable_all_event_upload()) {
    self.syncState.enableAllEventUpload = @(resp.enable_all_event_upload());
  }

  if (resp.has_disable_unknown_event_upload()) {
    self.syncState.disableUnknownEventUpload = @(resp.disable_unknown_event_upload());
  }

  self.syncState.eventBatchSize = kDefaultEventBatchSize;
  if (resp.batch_size() > 0) {
    self.syncState.eventBatchSize = resp.batch_size();
  }

  // Only set pushNotificationsFullSyncInterval when the server actually provides a value.
  // If neither field is set (e.g. sync v1 servers), leave the property nil so that the
  // push client doesn't adopt a bogus minimum interval.
  uint64_t value = resp.push_notification_full_sync_interval_seconds()
                       ?: resp.deprecated_fcm_full_sync_interval_seconds();
  if (value > 0) {
    self.syncState.pushNotificationsFullSyncInterval = @(MAX(value, kMinimumFullSyncInterval));
  }

  value = resp.push_notification_global_rule_sync_deadline_seconds()
              ?: resp.deprecated_fcm_global_rule_sync_deadline_seconds();
  self.syncState.pushNotificationsGlobalRuleSyncDeadline =
      (value < kDefaultPushNotificationsGlobalRuleSyncDeadline)
          ? kDefaultPushNotificationsGlobalRuleSyncDeadline
          : value;

  // Only set fullSyncInterval when the server actually provides a value.
  // If the field is unset (protobuf default 0), leave the property nil so the
  // sync manager falls back to the daemon's persisted interval or the default.
  value = resp.full_sync_interval_seconds();
  if (value > 0) {
    self.syncState.fullSyncInterval = @(MAX(value, kMinimumFullSyncInterval));
  }

  switch (resp.client_mode()) {
    case P::MONITOR: self.syncState.clientMode = SNTClientModeMonitor; break;
    case P::LOCKDOWN: self.syncState.clientMode = SNTClientModeLockdown; break;
    case P::STANDALONE: self.syncState.clientMode = SNTClientModeStandalone; break;
    default: break;
  }

  if (resp.has_allowed_path_regex()) {
    self.syncState.allowlistRegex = StringToNSString(resp.allowed_path_regex());
  } else if (resp.has_deprecated_whitelist_regex()) {
    self.syncState.allowlistRegex = StringToNSString(resp.deprecated_whitelist_regex());
  }

  if (resp.has_blocked_path_regex()) {
    self.syncState.blocklistRegex = StringToNSString(resp.blocked_path_regex());
  } else if (resp.has_deprecated_blacklist_regex()) {
    self.syncState.blocklistRegex = StringToNSString(resp.deprecated_blacklist_regex());
  }

  // New removable_media_policy takes precedence over deprecated fields.
  if (resp.has_removable_media_policy()) {
    const auto& policy = resp.removable_media_policy();
    switch (policy.action_case()) {
      case P::RemovableMediaPolicyT::kAllow:
        self.syncState.removableMediaAction = @"Allow";
        self.syncState.removableMediaRemountFlags = nil;
        break;
      case P::RemovableMediaPolicyT::kBlock:
        self.syncState.removableMediaAction = @"Block";
        self.syncState.removableMediaRemountFlags = nil;
        break;
      case P::RemovableMediaPolicyT::kRemount: {
        self.syncState.removableMediaAction = @"Remount";
        NSMutableArray<NSString*>* flags = [NSMutableArray array];
        for (const std::string& flag : policy.remount().flags()) {
          [flags addObject:StringToNSString(flag)];
        }
        self.syncState.removableMediaRemountFlags = flags;
        break;
      }
      default:
        SLOGW(@"Ignoring unrecognized RemovableMediaPolicy action from sync server: %d",
              policy.action_case());
        break;
    }
  } else if (resp.has_block_usb_mount()) {
    // Deprecated fallback — convert to new format at parse time.
    if (resp.block_usb_mount()) {
      NSMutableArray<NSString*>* flags = [NSMutableArray array];
      for (const std::string& mode : resp.remount_usb_mode()) {
        [flags addObject:StringToNSString(mode)];
      }
      self.syncState.removableMediaAction = [flags count] > 0 ? @"Remount" : @"Block";
      self.syncState.removableMediaRemountFlags = [flags count] > 0 ? flags : nil;
    } else {
      self.syncState.removableMediaAction = @"Allow";
      self.syncState.removableMediaRemountFlags = nil;
    }
  }

  if (resp.has_encrypted_removable_media_policy()) {
    const auto& policy = resp.encrypted_removable_media_policy();
    switch (policy.action_case()) {
      case P::RemovableMediaPolicyT::kAllow:
        self.syncState.encryptedRemovableMediaAction = @"Allow";
        self.syncState.encryptedRemovableMediaRemountFlags = nil;
        break;
      case P::RemovableMediaPolicyT::kBlock:
        self.syncState.encryptedRemovableMediaAction = @"Block";
        self.syncState.encryptedRemovableMediaRemountFlags = nil;
        break;
      case P::RemovableMediaPolicyT::kRemount: {
        self.syncState.encryptedRemovableMediaAction = @"Remount";
        NSMutableArray<NSString*>* flags = [NSMutableArray array];
        for (const std::string& flag : policy.remount().flags()) {
          [flags addObject:StringToNSString(flag)];
        }
        self.syncState.encryptedRemovableMediaRemountFlags = flags;
        break;
      }
      default:
        SLOGW(@"Ignoring unrecognized EncryptedRemovableMediaPolicy action from sync server: %d",
              policy.action_case());
        break;
    }
  }

  if (resp.has_override_file_access_action()) {
    switch (resp.override_file_access_action()) {
      case P::NONE: self.syncState.overrideFileAccessAction = @"NONE"; break;
      case P::AUDIT_ONLY: self.syncState.overrideFileAccessAction = @"AUDIT_ONLY"; break;
      case P::DISABLE: self.syncState.overrideFileAccessAction = @"DISABLE"; break;
      case P::FILE_ACCESS_ACTION_UNSPECIFIED:  // Intentional fallthrough
      default: self.syncState.overrideFileAccessAction = nil; break;
    }
  }

  if (resp.has_event_detail_url()) {
    self.syncState.eventDetailURL = StringToNSString(resp.event_detail_url());
  }

  if (resp.has_event_detail_text()) {
    self.syncState.eventDetailText = StringToNSString(resp.event_detail_text());
  }

  // Default sync type is SNTSyncTypeNormal
  //
  // Logic overview:
  // The requested sync type (clean or normal) is merely informative. The server
  // can choose to respond with a NORMAL, CLEAN or CLEAN_ALL.
  //
  // If the server responds that it will perform a clean sync, santa will
  // treat it as either a clean or CLEAN_ALL depending on which was requested.
  //
  // The server can also "override" the requested clean operation. If a normal
  // sync was requested, but the server responded that it was doing a clean or
  // CLEAN_ALL sync, that will take precedence. Similarly, if only a clean sync
  // was requested, the server can force a "CLEAN_ALL" operation to take place.

  // If kSyncType response key exists, it overrides the kCleanSyncDeprecated value
  // First check if the kSyncType reponse key exists. If so, it takes precedence
  // over the kCleanSyncDeprecated key.
  if (resp.has_sync_type()) {
    switch (resp.sync_type()) {
      case P::CLEAN:
        // If the client wants to Clean All, this takes precedence. The server
        // cannot override the client wanting to remove all rules.
        SLOGD(@"Clean sync requested by server");
        if (requestSyncType == SNTSyncTypeCleanAll) {
          self.syncState.syncType = SNTSyncTypeCleanAll;
        } else {
          self.syncState.syncType = SNTSyncTypeClean;
        }
        break;
      case P::CLEAN_ALL: self.syncState.syncType = SNTSyncTypeCleanAll; break;
      case P::SYNC_TYPE_UNSPECIFIED:  // Intentional fallthrough
      case P::NORMAL:                 // Intentional fallthrough
      default: self.syncState.syncType = SNTSyncTypeNormal; break;
    }
  } else if (resp.deprecated_clean_sync()) {
    // If the deprecated key is set, the type of sync clean performed should be
    // the type that was requested. This must be set appropriately so that it
    // can be propagated during the Rule Download stage so SNTRuleTable knows
    // which rules to delete.
    SLOGD(@"Clean sync requested by server");
    if (requestSyncType == SNTSyncTypeCleanAll) {
      self.syncState.syncType = SNTSyncTypeCleanAll;
    } else {
      self.syncState.syncType = SNTSyncTypeClean;
    }
  } else {
    // Fallback if unspecified is a normal sync
    self.syncState.syncType = SNTSyncTypeNormal;
  }

  // Always report the resolved sync type. Without this a server that silently ignores
  // `request_clean_sync` looks identical to one that was never asked, which leaves the client
  // requesting a clean sync on every sync with nothing in the log to explain why.
  SLOGD(@"Sync type: %@", SyncTypeName(self.syncState.syncType));
  if (self.syncState.syncType == SNTSyncTypeNormal && requestSyncType != SNTSyncTypeNormal) {
    SLOGW(@"Client requested a %@ sync but the server responded with a normal sync. The client "
          @"will keep requesting one until the server performs it.",
          SyncTypeName(requestSyncType));
  }

  if (!resp.push_issuer_token().empty() && !resp.push_token().empty()) {
    self.syncState.pushIssuerJWT = StringToNSString(resp.push_issuer_token());
    self.syncState.pushJWT = StringToNSString(resp.push_token());
    SLOGD(@"Preflight V%d: Received push token chain", P::kVersion);
  }

  // Runs before updateSyncSettings: the settings bundle reads sync state this call can change.
  P::HandlePreflightResponse(resp, self.syncState);

  // Update the daemon with the push token chain.
  [rop updateSyncSettings:PreflightConfigBundle(self.syncState)
                    reply:^{
                      SLOGD(@"Preflight V%d: Updated sync settings", P::kVersion);
                    }];

  return YES;
}

}  // namespace santa

#pragma clang diagnostic pop

#endif  // SANTA_SANTASYNCSERVICE_SNTSYNCPREFLIGHTIMPL_H
