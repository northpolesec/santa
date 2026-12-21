/// Copyright 2015 Google Inc. All rights reserved.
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

#import "Source/santasyncservice/SNTSyncPostflight.h"

#import "Source/santasyncservice/SNTSyncPostflightImpl.h"
#import "Source/santasyncservice/SNTSyncState.h"
#include "Source/santasyncservice/SyncV1.h"
#include "Source/santasyncservice/SyncV2.h"

@implementation SNTSyncPostflight

- (NSURL*)stageURL {
  NSString* stageName = [@"postflight" stringByAppendingFormat:@"/%@", self.syncState.machineID];
  return [NSURL URLWithString:stageName relativeToURL:self.syncState.syncBaseURL];
}

- (BOOL)sync {
  if (self.syncState.isSyncV2) {
    return santa::syncv2::Postflight(self);
  }
  return santa::Postflight<santa::SyncV1>(self);
}

@end
