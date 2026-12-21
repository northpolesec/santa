/// Copyright 2026 North Pole Security, Inc.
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

#import "Source/santasyncservice/SyncV2.h"

namespace santa::syncv2 {

bool Supported() {
  return false;
}

BOOL Preflight(SNTSyncPreflight* self, SNTSyncType requestSyncType) {
  return NO;
}

SNTDownloadedRuleSets* DownloadNewRules(SNTSyncRuleDownload* self) {
  return nil;
}

BOOL EventUpload(SNTSyncEventUpload* self, NSArray<SNTStoredEvent*>* events) {
  return NO;
}

BOOL Postflight(SNTSyncPostflight* self) {
  return NO;
}

id<SNTPushNotificationsClientDelegate> CreatePushClient(
    id<SNTPushNotificationsSyncDelegate> syncDelegate) {
  return nil;
}

BOOL UploadSignalReports(SNTSyncState* syncState) {
  return NO;
}

BOOL DrainCommands(SNTSyncState* syncState, id<SNTPushNotificationsSyncDelegate> syncDelegate) {
  return NO;
}

BOOL PublishMetrics(SNTSyncState* syncState, NSDictionary* metrics) {
  return NO;
}

}  // namespace santa::syncv2
