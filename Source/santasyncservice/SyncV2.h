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

#ifndef SANTA_SANTASYNCSERVICE_SYNCV2_H
#define SANTA_SANTASYNCSERVICE_SYNCV2_H

#import <Foundation/Foundation.h>

#import "Source/common/SNTCommonEnums.h"

@class SNTDownloadedRuleSets;
@class SNTStoredEvent;
@class SNTSyncEventUpload;
@class SNTSyncPostflight;
@class SNTSyncPreflight;
@class SNTSyncRuleDownload;
@class SNTSyncState;
@protocol SNTPushNotificationsClientDelegate;
@protocol SNTPushNotificationsSyncDelegate;

// Entry points into sync v2. The implementation is chosen at build time. In a
// build without sync v2, Supported() returns false and the other functions do
// nothing and return NO or nil.
namespace santa::syncv2 {

// Whether this build includes sync v2.
bool Supported();

BOOL Preflight(SNTSyncPreflight* self, SNTSyncType requestSyncType);
SNTDownloadedRuleSets* DownloadNewRules(SNTSyncRuleDownload* self);
BOOL EventUpload(SNTSyncEventUpload* self, NSArray<SNTStoredEvent*>* events);
BOOL Postflight(SNTSyncPostflight* self);

// Returns a new push notification client for sync v2, or nil.
id<SNTPushNotificationsClientDelegate> CreatePushClient(
    id<SNTPushNotificationsSyncDelegate> syncDelegate);

// Uploads the signal reports pending in santad. Blocks until done.
BOOL UploadSignalReports(SNTSyncState* syncState);

// Runs the commands the sync server has queued for this host, until none are
// left. Blocks until done.
BOOL DrainCommands(SNTSyncState* syncState, id<SNTPushNotificationsSyncDelegate> syncDelegate);

// Sends the metrics dictionary to the sync server.
BOOL PublishMetrics(SNTSyncState* syncState, NSDictionary* metrics);

}  // namespace santa::syncv2

#endif  // SANTA_SANTASYNCSERVICE_SYNCV2_H
