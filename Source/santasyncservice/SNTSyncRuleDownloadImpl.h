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

#ifndef SANTA_SANTASYNCSERVICE_SNTSYNCRULEDOWNLOADIMPL_H
#define SANTA_SANTASYNCSERVICE_SNTSYNCRULEDOWNLOADIMPL_H

#include <string>

#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTLogging.h"
#import "Source/common/SNTRule.h"
#import "Source/common/SNTSyncConstants.h"
#import "Source/common/String.h"
#import "Source/santasyncservice/SNTDownloadedRuleSets.h"
#import "Source/santasyncservice/SNTPushNotificationsTracker.h"
#import "Source/santasyncservice/SNTSyncLogging.h"
#import "Source/santasyncservice/SNTSyncRuleDownload.h"
#import "Source/santasyncservice/SNTSyncState.h"
#include "Source/santasyncservice/SyncV1.h"
#include "google/protobuf/arena.h"

namespace santa {

template <typename P>
SNTRule* RuleFromProtoRule(const typename P::RuleT& rule) {
  NSString* identifier = StringToNSString(rule.identifier());
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  if (!identifier.length) identifier = StringToNSString(rule.deprecated_sha256());
#pragma clang diagnostic pop
  if (!identifier.length) {
    LOGE(@"Failed to process rule with no identifier");
    return nil;
  }

  const RuleExtras extras = P::ExtrasForRule(rule);

  SNTRuleState state;
  if (extras.state) {
    state = *extras.state;
  } else {
    switch (rule.policy()) {
      case P::ALLOWLIST: state = SNTRuleStateAllow; break;
      case P::ALLOWLIST_COMPILER: state = SNTRuleStateAllowCompiler; break;
      case P::BLOCKLIST: state = SNTRuleStateBlock; break;
      case P::SILENT_BLOCKLIST: state = SNTRuleStateSilentBlock; break;
      case P::SILENT_GUI_BLOCKLIST: state = SNTRuleStateSilentBlockGUI; break;
      case P::SILENT_TTY_BLOCKLIST: state = SNTRuleStateSilentBlockTTY; break;
      case P::REMOVE: state = SNTRuleStateRemove; break;
      case P::CEL: state = SNTRuleStateCEL; break;
      default: LOGE(@"Failed to process rule with unknown policy: %d", rule.policy()); return nil;
    }
  }

  SNTRuleType type;
  switch (rule.rule_type()) {
    case P::BINARY: type = SNTRuleTypeBinary; break;
    case P::CERTIFICATE: type = SNTRuleTypeCertificate; break;
    case P::TEAMID: type = SNTRuleTypeTeamID; break;
    case P::SIGNINGID: type = SNTRuleTypeSigningID; break;
    case P::CDHASH: type = SNTRuleTypeCDHash; break;
    default: LOGE(@"Failed to process rule with unknown type: %d", rule.rule_type()); return nil;
  }

  const std::string& custom_msg = rule.custom_msg();
  NSString* customMsg = (!custom_msg.empty()) ? StringToNSString(custom_msg) : nil;

  const std::string& custom_url = rule.custom_url();
  NSString* customURL = (!custom_url.empty()) ? StringToNSString(custom_url) : nil;

  // The button label has to fit on a button, so cap it (kEventDetailButtonTextMaxLength).
  const std::string& button_label = rule.event_detail_button_label();
  NSString* eventDetailButtonText =
      (!button_label.empty()) ? santa::TruncateNSStringToLength(StringToNSString(button_label),
                                                                kEventDetailButtonTextMaxLength)
                              : nil;

  const std::string& cel_expr = rule.cel_expr();
  NSString* celExpr = (!cel_expr.empty()) ? StringToNSString(cel_expr) : nil;

  return [[SNTRule alloc] initWithIdentifier:identifier
                                       state:state
                                        type:type
                                   customMsg:customMsg
                                   customURL:customURL
                       eventDetailButtonText:eventDetailButtonText
                                     celExpr:celExpr
                              seatbeltPolicy:extras.seatbeltPolicy
                                      ruleId:extras.ruleId];
}

template <typename P>
void ProcessDeprecatedBundleNotificationsForRule(SNTRule* rule,
                                                 const typename P::RuleT* protoRule) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
  // Check rule for extra notification related info.
  if (rule.state == SNTRuleStateAllow || rule.state == SNTRuleStateAllowCompiler) {
    // primaryHash is the bundle hash if there was a bundle hash included in the rule, otherwise
    // it is simply the binary hash.
    NSString* primaryHash = StringToNSString(protoRule->file_bundle_hash());
    if (primaryHash.length != 64) {
      primaryHash = rule.identifier;
    }

    // As we read in rules, we update the "remaining count" information. This count represents the
    // number of rules associated with the primary hash that still need to be downloaded and added.
    [[SNTPushNotificationsTracker tracker]
        decrementPendingRulesForHash:primaryHash
                      totalRuleCount:@(protoRule->file_bundle_binary_count())];
  }
#pragma clang diagnostic pop
}

template <typename P>
void ProcessBundleNotificationsForRule(SNTSyncRuleDownload* self, SNTRule* rule,
                                       const typename P::RuleT* protoRule) {
  // Display a system notification if notification_app_name is set and this is not a clean sync.
  NSString* appName = StringToNSString(protoRule->notification_app_name());
  if (appName.length) {
    // If notification_app_name is set but this is a clean sync, return early. We don't want to
    // spam users with notifications for many apps that might be included in a clean sync, and
    // we don't want to fallback to the deprecated behavior. Also ignore app name if the rule state
    // is remove.
    if (self.syncState.syncType != SNTSyncTypeNormal || rule.state == SNTRuleStateRemove) return;
    [[SNTPushNotificationsTracker tracker] addNotification:[@{
                                             kFileName : appName,
                                             kFileBundleBinaryCount : @(0)
                                           } mutableCopy]
                                                   forHash:rule.identifier];
    return;
  }

  // If notification_app_name is not set, continue processing with deprecated behavior.
  ProcessDeprecatedBundleNotificationsForRule<P>(rule, protoRule);
}

// Downloads new rules from server and converts them into SNTRule.
// Returns an array of all converted rules, or nil if there was a server problem.
// Note that rules from the server are filtered.
template <typename P>
SNTDownloadedRuleSets* DownloadNewRules(SNTSyncRuleDownload* self) {
  google::protobuf::Arena arena;

  self.syncState.rulesReceived = 0;
  self.syncState.fileAccessRulesReceived = 0;
  self.syncState.networkFlowRulesReceived = 0;
  self.syncState.signalsReceived = 0;
  NSMutableArray<SNTRule*>* newRules = [NSMutableArray array];
  NSMutableArray<SNTFileAccessRule*>* newFileAccessRules = [NSMutableArray array];
  NSMutableArray<SNTNetworkFlowRule*>* newNetworkRules = [NSMutableArray array];
  NSMutableArray<SNTSignal*>* newSignals = [NSMutableArray array];
  std::string cursor;

  do {
    @autoreleasepool {
      auto req = google::protobuf::Arena::Create<typename P::RuleDownloadRequestT>(&arena);
      req->set_machine_id(NSStringToUTF8String(self.syncState.machineID));

      if (!cursor.empty()) {
        req->set_cursor(cursor);
      }
      typename P::RuleDownloadResponseT response;
      NSError* err = [self performRequest:[self requestWithMessage:req]
                              intoMessage:&response
                                  timeout:30];

      if (err) {
        SLOGE(@"Error downloading rules: %@", err);
        return nil;
      }

      for (const typename P::RuleT& rule : response.rules()) {
        SNTRule* r = RuleFromProtoRule<P>(rule);
        if (!r) {
          SLOGD(@"Ignoring bad rule: %s", rule.Utf8DebugString().c_str());
          continue;
        }
        ProcessBundleNotificationsForRule<P>(self, r, &rule);
        [newRules addObject:r];
      }

      P::ConvertExtraRules(response, self.syncState, newFileAccessRules, newNetworkRules,
                           newSignals);

      cursor = response.cursor();
      SLOGI(@"Received %lu rules", (unsigned long)response.rules_size());
      self.syncState.rulesReceived += response.rules_size();
    }
  } while (!cursor.empty());

  self.syncState.rulesProcessed = newRules.count;
  self.syncState.fileAccessRulesProcessed = newFileAccessRules.count;
  self.syncState.networkFlowRulesProcessed = newNetworkRules.count;
  self.syncState.signalsProcessed = newSignals.count;

  return [[SNTDownloadedRuleSets alloc] initWithExecutionRules:newRules
                                               fileAccessRules:newFileAccessRules
                                                  networkRules:newNetworkRules
                                                       signals:newSignals];
}

}  // namespace santa

#endif  // SANTA_SANTASYNCSERVICE_SNTSYNCRULEDOWNLOADIMPL_H
