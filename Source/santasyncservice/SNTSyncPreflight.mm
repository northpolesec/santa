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

#import "Source/santasyncservice/SNTSyncPreflight.h"

#import "Source/common/MOLXPCConnection.h"
#import "Source/common/SNTXPCControlInterface.h"
#import "Source/santasyncservice/SNTSyncLogging.h"
#import "Source/santasyncservice/SNTSyncPreflightImpl.h"
#import "Source/santasyncservice/SNTSyncState.h"
#include "Source/santasyncservice/SyncV1.h"
#include "Source/santasyncservice/SyncV2.h"

@implementation SNTSyncPreflight

- (NSURL*)stageURL {
  NSString* stageName = [@"preflight" stringByAppendingFormat:@"/%@", self.syncState.machineID];
  return [NSURL URLWithString:stageName relativeToURL:self.syncState.syncBaseURL];
}

- (BOOL)sync {
  id<SNTDaemonControlXPC> rop = [self.daemonConn synchronousRemoteObjectProxy];
  __block SNTSyncType requestSyncType = SNTSyncTypeNormal;
  [rop syncTypeRequired:^(SNTSyncType syncTypeRequired) {
    requestSyncType = syncTypeRequired;
  }];

  if (self.syncState.isSyncV2) {
    return santa::syncv2::Preflight(self, requestSyncType);
  }
  if (!santa::Preflight<santa::SyncV1>(self, requestSyncType)) {
    return NO;
  }

  if (self.syncState.pushIssuerJWT.length && self.syncState.pushJWT.length) {
    __block BOOL isSyncV2 = NO;
    [rop isSyncV2Enabled:^(BOOL reply) {
      isSyncV2 = reply;
    }];
    if (isSyncV2 && santa::syncv2::Supported()) {
      SLOGI(@"Preflight V1: Received a valid push token chain, updating to sync v2");
      // Force a clean sync to ensure any previously skipped v2 rules are
      // processed.
      self.syncState.isSyncV2 = YES;
      return santa::syncv2::Preflight(
          self, requestSyncType == SNTSyncTypeCleanAll ? SNTSyncTypeCleanAll : SNTSyncTypeClean);
    }
  }
  return YES;
}

@end
