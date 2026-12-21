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

#import "Source/santasyncservice/SNTSyncRuleDownload.h"
#import "Source/common/SNTCommonEnums.h"

#import <Foundation/Foundation.h>

#import "Source/common/MOLXPCConnection.h"
#import "Source/common/SNTSyncConstants.h"
#import "Source/common/SNTXPCControlInterface.h"
#import "Source/santasyncservice/SNTDownloadedRuleSets.h"
#import "Source/santasyncservice/SNTPushNotificationsTracker.h"
#import "Source/santasyncservice/SNTSyncConfigBundle.h"
#import "Source/santasyncservice/SNTSyncLogging.h"
#import "Source/santasyncservice/SNTSyncRuleDownloadImpl.h"
#import "Source/santasyncservice/SNTSyncState.h"
#include "Source/santasyncservice/SyncV1.h"
#include "Source/santasyncservice/SyncV2.h"

SNTRuleCleanup SyncTypeToRuleCleanup(SNTSyncType syncType) {
  switch (syncType) {
    case SNTSyncTypeNormal: return SNTRuleCleanupNone;
    case SNTSyncTypeClean: return SNTRuleCleanupNonTransitive;
    case SNTSyncTypeCleanAll: return SNTRuleCleanupAll;
    default: return SNTRuleCleanupNone;
  }
}

@implementation SNTSyncRuleDownload

- (NSURL*)stageURL {
  NSString* stageName = [@"ruledownload" stringByAppendingFormat:@"/%@", self.syncState.machineID];
  return [NSURL URLWithString:stageName relativeToURL:self.syncState.syncBaseURL];
}

- (BOOL)sync {
  // Grab the new rules from server
  SNTDownloadedRuleSets* newRules;
  if (self.syncState.isSyncV2) {
    newRules = santa::syncv2::DownloadNewRules(self);
  } else {
    newRules = santa::DownloadNewRules<santa::SyncV1>(self);
  }
  // `DownloadNewRules` returns nil if there was a problem with the download
  if (!newRules) {
    return NO;
  }

  // If the request was successfully completed, but no new rules received, just return
  if (!newRules.executionRules.count && !newRules.fileAccessRules.count &&
      !newRules.networkRules.count && !newRules.signals.count) {
    return YES;
  }

  // Tell santad to add the new rules to the database.
  // Wait until finished or until 5 minutes pass.
  dispatch_semaphore_t sema = dispatch_semaphore_create(0);
  __block NSArray<NSError*>* errors;
  __block BOOL success;
  [[self.daemonConn remoteObjectProxy]
      databaseRuleAddExecutionRules:newRules.executionRules
                    fileAccessRules:newRules.fileAccessRules
                   networkFlowRules:newRules.networkRules
                            signals:newRules.signals
                        ruleCleanup:SyncTypeToRuleCleanup(self.syncState.syncType)
                             source:SNTRuleAddSourceSyncService
                              reply:^(BOOL didSucceed, NSArray<NSError*>* e) {
                                errors = e;
                                success = didSucceed;
                                dispatch_semaphore_signal(sema);
                              }];
  if (dispatch_semaphore_wait(sema, dispatch_time(DISPATCH_TIME_NOW, 300 * NSEC_PER_SEC))) {
    SLOGE(@"Failed to add rule(s) to database: timeout sending rules to daemon");
    return NO;
  }

  if (!success) {
    SLOGE(@"Failed to add rule(s) to database:");
    for (NSError* e in errors) {
      SLOGE(@"\t%@. Reason: %@", e.localizedDescription, e.localizedFailureReason);
    }
    return NO;
  } else if (errors.count > 0) {
    SLOGW(@"Added rule(s) to database but with the following reported issues:");
    for (NSError* e in errors) {
      SLOGW(@"\t%@. Reason: %@", e.localizedDescription, e.localizedFailureReason);
    }
  }

  // Tell santad to record a successful rules sync and wait for it to finish.
  sema = dispatch_semaphore_create(0);
  [[self.daemonConn remoteObjectProxy] updateSyncSettings:RuleSyncConfigBundle()
                                                    reply:^{
                                                      dispatch_semaphore_signal(sema);
                                                    }];
  dispatch_semaphore_wait(sema, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC));

  if (newRules.executionRules.count) {
    SLOGI(@"Processed %lu execution rules", newRules.executionRules.count);
  }

  if (newRules.fileAccessRules.count) {
    SLOGI(@"Processed %lu file access rules", newRules.fileAccessRules.count);
  }

  if (newRules.networkRules.count) {
    SLOGI(@"Processed %lu network flow rules", newRules.networkRules.count);
  }

  if (newRules.signals.count) {
    SLOGI(@"Processed %lu signal rules", newRules.signals.count);
  }

  // Send out push notifications about any newly allowed binaries
  // that had been previously blocked by santad.
  [self announceUnblockingRules:newRules.executionRules];
  return YES;
}

// Send out push notifications for allowed bundles/binaries whose rule download was preceded by
// an associated announcing FCM message.
- (void)announceUnblockingRules:(NSArray<SNTRule*>*)newRules {
  if (newRules.count == 0) {
    // No new execution rules received
    return;
  }

  NSMutableArray* processed = [NSMutableArray array];
  SNTPushNotificationsTracker* tracker = [SNTPushNotificationsTracker tracker];
  [[tracker all]
      enumerateKeysAndObjectsUsingBlock:^(NSString* key, NSDictionary* notifier, BOOL* stop) {
        // Each notifier object is a dictionary with name and count keys. If the count has been
        // decremented to zero, then this means that we have downloaded all of the rules associated
        // with this SHA256 hash (which might be a bundle hash or a binary hash), in which case we
        // are OK to show a notification that the named bundle/binary can be run.
        NSNumber* remaining = notifier[kFileBundleBinaryCount];
        if (remaining && [remaining intValue] == 0) {
          [processed addObject:key];
          NSString* app = notifier[kFileName];
          [[self.daemonConn remoteObjectProxy] postRuleSyncNotificationForApplication:app
                                                                                reply:^{
                                                                                }];
        }
      }];

  [tracker removeNotificationsForHashes:processed];
}

@end
