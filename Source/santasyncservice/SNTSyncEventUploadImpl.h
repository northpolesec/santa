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

#ifndef SANTA_SANTASYNCSERVICE_SNTSYNCEVENTUPLOADIMPL_H
#define SANTA_SANTASYNCSERVICE_SNTSYNCEVENTUPLOADIMPL_H

#include <string>

#include "Source/common/EncodeEntitlements.h"
#import "Source/common/MOLCertificate.h"
#import "Source/common/MOLXPCConnection.h"
#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTConfigurator.h"
#import "Source/common/SNTLogging.h"
#import "Source/common/SNTStoredEvent.h"
#import "Source/common/SNTStoredExecutionEvent.h"
#import "Source/common/SNTStoredFileAccessEvent.h"
#import "Source/common/SNTStoredNetworkFlowEvent.h"
#import "Source/common/SNTStoredNetworkMountEvent.h"
#import "Source/common/SNTStoredProcess.h"
#import "Source/common/SNTStoredTemporaryAdminModeAuditEvent.h"
#import "Source/common/SNTStoredTemporaryMonitorModeAuditEvent.h"
#import "Source/common/SNTStoredUSBMountEvent.h"
#import "Source/common/SNTXPCControlInterface.h"
#import "Source/common/String.h"
#import "Source/santasyncservice/SNTSyncEventUpload.h"
#import "Source/santasyncservice/SNTSyncLogging.h"
#import "Source/santasyncservice/SNTSyncState.h"
#include "Source/santasyncservice/SyncV1.h"
#include "google/protobuf/arena.h"

namespace santa {

// Stored events with no message that every protocol family shares. The family's
// AddOtherEvent uploads them or drops them.
inline bool IsOtherEvent(SNTStoredEvent* event) {
  return [event isKindOfClass:[SNTStoredNetworkFlowEvent class]] ||
         [event isKindOfClass:[SNTStoredTemporaryMonitorModeAuditEvent class]] ||
         [event isKindOfClass:[SNTStoredTemporaryAdminModeAuditEvent class]] ||
         [event isKindOfClass:[SNTStoredNetworkMountEvent class]] ||
         [event isKindOfClass:[SNTStoredUSBMountEvent class]];
}

template <typename P>
BOOL PerformRequest(SNTSyncEventUpload* self, google::protobuf::Message* req, int eventsInBatch) {
  if (eventsInBatch == 0) {
    return YES;
  }

  if (self.syncState.syncType == SNTSyncTypeNormal ||
      [[SNTConfigurator configurator] enableCleanSyncEventUpload]) {
    typename P::EventUploadResponseT response;
    NSError* err = [self performRequest:[self requestWithMessage:req]
                            intoMessage:&response
                                timeout:30];
    if (err) {
      SLOGE(@"Failed to upload events: %@", err);
      return NO;
    }

    // A list of bundle hashes that require their related binary events to be uploaded.
    if (response.event_upload_bundle_binaries_size()) {
      self.syncState.bundleBinaryRequests =
          [NSMutableArray arrayWithCapacity:response.event_upload_bundle_binaries_size()];
      for (const std::string& bundle_binary : response.event_upload_bundle_binaries()) {
        [(NSMutableArray*)self.syncState.bundleBinaryRequests
            addObject:santa::StringToNSString(bundle_binary)];
      }
    }
    SLOGI(@"Uploaded %d events", eventsInBatch);
  }
  return YES;
}

// Populates a proto Certificate from a MOLCertificate. The proto type is deduced,
// so one function serves every protocol family.
template <typename CertT>
void PopulateCertificate(CertT* c, MOLCertificate* cert) {
  c->set_sha256(NSStringToUTF8String(cert.SHA256));
  c->set_cn(NSStringToUTF8String(cert.commonName));
  c->set_org(NSStringToUTF8String(cert.orgName));
  c->set_ou(NSStringToUTF8String(cert.orgUnit));
  c->set_valid_from([cert.validFrom timeIntervalSince1970]);
  c->set_valid_until([cert.validUntil timeIntervalSince1970]);
}

// Populates one node of a process_chain from a stored process descriptor,
// including its signing chain. The proto type is deduced, so one function serves
// every protocol family.
template <typename ProcT>
void PopulateProcess(ProcT* proc, SNTStoredProcess* p) {
  if (p.filePath) {
    proc->set_file_path(NSStringToUTF8StringView(p.filePath));
  }
  if (p.fileSHA256) {
    proc->set_file_sha256(NSStringToUTF8StringView(p.fileSHA256));
  }
  if (p.cdhash) {
    proc->set_cdhash(NSStringToUTF8StringView(p.cdhash));
  }
  if (p.signingID) {
    proc->set_signing_id(NSStringToUTF8StringView(p.signingID));
  }
  if (p.teamID) {
    proc->set_team_id(NSStringToUTF8StringView(p.teamID));
  }
  if (p.pid) {
    proc->set_pid([p.pid intValue]);
  }
  for (MOLCertificate* cert in p.signingChain) {
    PopulateCertificate(proc->add_signing_chain(), cert);
  }
}

template <typename P>
typename P::EventT* MessageForExecutionEvent(SNTStoredExecutionEvent* event,
                                             google::protobuf::Arena* arena) {
  auto e = google::protobuf::Arena::Create<typename P::EventT>(arena);

  e->set_file_sha256(NSStringToUTF8String(event.fileSHA256));
  e->set_file_path(NSStringToUTF8String([event.filePath stringByDeletingLastPathComponent]));
  e->set_file_name(NSStringToUTF8String([event.filePath lastPathComponent]));
  e->set_executing_user(NSStringToUTF8String(event.executingUser));
  e->set_execution_time([event.occurrenceDate timeIntervalSince1970]);

  for (NSString* user in event.loggedInUsers) {
    e->add_logged_in_users(NSStringToUTF8String(user));
  }
  for (NSString* session in event.currentSessions) {
    e->add_current_sessions(NSStringToUTF8String(session));
  }

  switch (event.decision) {
    case SNTEventStateAllowUnknown: e->set_decision(P::ALLOW_UNKNOWN); break;
    case SNTEventStateAllowBinary: e->set_decision(P::ALLOW_BINARY); break;
    case SNTEventStateAllowCompilerBinary: e->set_decision(P::ALLOW_BINARY); break;
    case SNTEventStateAllowCertificate: e->set_decision(P::ALLOW_CERTIFICATE); break;
    case SNTEventStateAllowScope: e->set_decision(P::ALLOW_SCOPE); break;
    case SNTEventStateAllowTeamID: e->set_decision(P::ALLOW_TEAMID); break;
    case SNTEventStateAllowSigningID: e->set_decision(P::ALLOW_SIGNINGID); break;
    case SNTEventStateAllowCompilerSigningID: e->set_decision(P::ALLOW_SIGNINGID); break;
    case SNTEventStateAllowCDHash: e->set_decision(P::ALLOW_CDHASH); break;
    case SNTEventStateAllowCompilerCDHash: e->set_decision(P::ALLOW_CDHASH); break;
    case SNTEventStateBlockUnknown: e->set_decision(P::BLOCK_UNKNOWN); break;
    case SNTEventStateBlockBinary: e->set_decision(P::BLOCK_BINARY); break;
    case SNTEventStateBlockCertificate: e->set_decision(P::BLOCK_CERTIFICATE); break;
    case SNTEventStateBlockScope: e->set_decision(P::BLOCK_SCOPE); break;
    case SNTEventStateBlockTeamID: e->set_decision(P::BLOCK_TEAMID); break;
    case SNTEventStateBlockSigningID: e->set_decision(P::BLOCK_SIGNINGID); break;
    case SNTEventStateBlockCDHash: e->set_decision(P::BLOCK_CDHASH); break;
    case SNTEventStateBlockCELFallback: e->set_decision(P::BLOCK_CEL_FALLBACK); break;
    case SNTEventStateBlockBinaryMismatch: e->set_decision(P::BLOCK_BINARY_MISMATCH); break;
    case SNTEventStateAllowCELFallback: e->set_decision(P::ALLOW_CEL_FALLBACK); break;
    case SNTEventStateAllowCompilerCELFallback: e->set_decision(P::ALLOW_CEL_FALLBACK); break;
    case SNTEventStateAllowPlatform: e->set_decision(P::ALLOW_PLATFORM); break;
    case SNTEventStateAllowTransitive: return nullptr;
    case SNTEventStateAllowLocalBinary: return nullptr;
    case SNTEventStateAllowLocalSigningID: return nullptr;
    case SNTEventStateAllowPendingTransitive: return nullptr;
    case SNTEventStateBlockLongPath: return nullptr;
    case SNTEventStateAllow: return nullptr;
    case SNTEventStateBlock: return nullptr;
    case SNTEventStateUnknown: return nullptr;
    case SNTEventStateBundleBinary:
      e->set_decision(P::BUNDLE_BINARY);
      e->clear_execution_time();
      break;
  }

  e->set_file_bundle_id(NSStringToUTF8String(event.fileBundleID));
  e->set_file_bundle_path(NSStringToUTF8String(event.fileBundlePath));
  e->set_file_bundle_executable_rel_path(NSStringToUTF8String(event.fileBundleExecutableRelPath));
  e->set_file_bundle_name(NSStringToUTF8String(event.fileBundleName));
  e->set_file_bundle_version(NSStringToUTF8String(event.fileBundleVersion));
  e->set_file_bundle_version_string(NSStringToUTF8String(event.fileBundleVersionString));
  e->set_file_bundle_hash(NSStringToUTF8String(event.fileBundleHash));
  e->set_file_bundle_hash_millis([event.fileBundleHashMilliseconds unsignedIntValue]);
  e->set_file_bundle_binary_count([event.fileBundleBinaryCount unsignedIntValue]);

  e->set_pid([event.pid unsignedIntValue]);
  e->set_ppid([event.ppid unsignedIntValue]);
  e->set_parent_name(NSStringToUTF8String(event.parentName));

  e->set_quarantine_data_url(NSStringToUTF8String(event.quarantineDataURL));
  e->set_quarantine_referer_url(NSStringToUTF8String(event.quarantineRefererURL));
  e->set_quarantine_timestamp([event.quarantineTimestamp timeIntervalSince1970]);
  e->set_quarantine_agent_bundle_id(NSStringToUTF8String(event.quarantineAgentBundleID));

  e->set_team_id(NSStringToUTF8String(event.teamID));
  e->set_signing_id(NSStringToUTF8String(event.signingID));
  e->set_cdhash(NSStringToUTF8String(event.cdhash));
  e->set_cs_flags(event.codesigningFlags);
  e->set_secure_signing_time([event.secureSigningTime timeIntervalSince1970]);
  e->set_signing_time([event.signingTime timeIntervalSince1970]);

  switch (event.signingStatus) {
    case SNTSigningStatusUnsigned: e->set_signing_status(P::SIGNING_STATUS_UNSIGNED); break;
    case SNTSigningStatusInvalid: e->set_signing_status(P::SIGNING_STATUS_INVALID); break;
    case SNTSigningStatusAdhoc: e->set_signing_status(P::SIGNING_STATUS_ADHOC); break;
    case SNTSigningStatusDevelopment: e->set_signing_status(P::SIGNING_STATUS_DEVELOPMENT); break;
    case SNTSigningStatusProduction: e->set_signing_status(P::SIGNING_STATUS_PRODUCTION); break;
    default: e->set_signing_status(P::SIGNING_STATUS_UNSPECIFIED); break;
  }

  for (MOLCertificate* cert in event.signingChain) {
    PopulateCertificate(e->add_signing_chain(), cert);
  }

  typename P::EntitlementInfoT* pb_entitlement_info = e->mutable_entitlement_info();

  santa::EncodeEntitlementsCommon(
      event.entitlements, event.entitlementsFiltered,
      ^(NSUInteger count, bool is_filtered) {
        pb_entitlement_info->set_entitlements_filtered(is_filtered);
        pb_entitlement_info->mutable_entitlements()->Reserve((int)count);
      },
      ^(NSString* entitlement, NSString* value) {
        typename P::EntitlementT* pb_entitlement = pb_entitlement_info->add_entitlements();
        pb_entitlement->set_key(NSStringToUTF8StringView(entitlement));
        pb_entitlement->set_value(NSStringToUTF8StringView(value));
      });

  // TODO: Add support the for Standalone Approval field so that a sync service
  // can be notified that a user self approved a binary.

  if (event.staticRule) {
    e->set_static_rule(true);
  }

  P::ExtendEvent(e, event);

  if (event.identityUnverified) {
    e->set_identity_unverified(true);
  }

  return e;
}

template <typename P>
typename P::FileAccessEventT* MessageForFileAccessEvent(SNTStoredFileAccessEvent* event,
                                                        google::protobuf::Arena* arena) {
  auto e = google::protobuf::Arena::Create<typename P::FileAccessEventT>(arena);

  e->set_rule_version(NSStringToUTF8StringView(event.ruleVersion));
  e->set_rule_name(NSStringToUTF8StringView(event.ruleName));
  e->set_target(NSStringToUTF8StringView(event.accessedPath));
  e->set_access_time([event.occurrenceDate timeIntervalSince1970]);

  switch (event.decision) {
    case FileAccessPolicyDecision::kDenied: e->set_decision(P::FILE_ACCESS_DECISION_DENIED); break;
    case FileAccessPolicyDecision::kDeniedInvalidSignature:
      e->set_decision(P::FILE_ACCESS_DECISION_DENIED_INVALID_SIGNATURE);
      break;
    case FileAccessPolicyDecision::kAllowedAuditOnly:
      e->set_decision(P::FILE_ACCESS_DECISION_AUDIT_ONLY);
      break;
    case FileAccessPolicyDecision::kNoPolicy: return nullptr;
    case FileAccessPolicyDecision::kAllowed: return nullptr;
    case FileAccessPolicyDecision::kAllowedReadAccess: return nullptr;
    default: return nullptr;
  }

  P::ExtendEvent(e, event);

  for (SNTStoredProcess* p = event.process; p != nil; p = p.parent) {
    PopulateProcess(e->add_process_chain(), p);
  }

  return e;
}

template <typename P>
BOOL EventUpload(SNTSyncEventUpload* self, NSArray<SNTStoredEvent*>* events) {
  google::protobuf::Arena arena;
  google::protobuf::Arena* pArena = &arena;
  NSMutableSet* eventIds = [NSMutableSet setWithCapacity:events.count];
  auto req = google::protobuf::Arena::Create<typename P::EventUploadRequestT>(&arena);
  req->set_machine_id(NSStringToUTF8String(self.syncState.machineID));
  __block BOOL success = YES;
  NSUInteger finalIdx = (events.count - 1);

  [events enumerateObjectsUsingBlock:^(SNTStoredEvent* event, NSUInteger idx, BOOL* stop) {
    // Track the idx as processed immediately so that it will always be removed
    // from the database, even if not uploaded.
    if (event.idx) [eventIds addObject:event.idx];

    if ([event isKindOfClass:[SNTStoredExecutionEvent class]]) {
      if (auto e = MessageForExecutionEvent<P>((SNTStoredExecutionEvent*)event, pArena)) {
        req->mutable_events()->UnsafeArenaAddAllocated(e);
      }
    } else if ([event isKindOfClass:[SNTStoredFileAccessEvent class]]) {
      if (auto e = MessageForFileAccessEvent<P>((SNTStoredFileAccessEvent*)event, pArena)) {
        req->mutable_file_access_events()->UnsafeArenaAddAllocated(e);
      }
    } else if (IsOtherEvent(event)) {
      P::AddOtherEvent(req, event, pArena);
    } else {
      // This shouldn't be able to happen. But if it does, log a warning and continue. We still
      // want to continue on in case this is the last event being enumerated so that anything in
      // the batch still gets uploaded.
      LOGW(@"Unexpected event type in event upload: %@", [event class]);
    }

    int totalEventCount = req->events_size() + req->file_access_events_size() +
                          req->audit_events_size() + P::ExtraEventCount(*req);

    if (totalEventCount >= self.syncState.eventBatchSize || idx == finalIdx) {
      if (!PerformRequest<P>(self, req, totalEventCount)) {
        success = NO;
        *stop = YES;
        return;
      }

      // Remove event IDs. For Bundle Events the ID is 0 so nothing happens.
      [[self.daemonConn remoteObjectProxy] databaseRemoveEventsWithIDs:[eventIds allObjects]];

      [eventIds removeAllObjects];
      req->Clear();
      req->set_machine_id(NSStringToUTF8String(self.syncState.machineID));
    }
  }];

  // Handle the case where no events generated messages to send (e.g. all transitive)
  // Note: Check for success in case there are events in the set that failed to upload.
  if (success && eventIds.count > 0) {
    [[self.daemonConn remoteObjectProxy] databaseRemoveEventsWithIDs:[eventIds allObjects]];
  }

  return success;
}

}  // namespace santa

#endif  // SANTA_SANTASYNCSERVICE_SNTSYNCEVENTUPLOADIMPL_H
