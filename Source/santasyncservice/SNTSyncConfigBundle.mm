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

#import <Foundation/Foundation.h>

#import "Source/common/SNTCELFallbackRule.h"
#import "Source/common/SNTExportConfiguration.h"
#import "Source/common/SNTModeTransition.h"
#import "Source/common/SNTTemporaryAdminPolicy.h"
#import "Source/common/ne/SNTSyncNetworkExtensionSettings.h"
#import "Source/santasyncservice/SNTSyncConfigBundle.h"

// Expose necessary setters for SNTConfigBundle properties related to Postflight
@interface SNTConfigBundle (ConfigBundleCreator)
@property NSNumber* clientMode;
@property NSNumber* executableIntegrityPolicy;
@property NSNumber* disableExecutableIntegrityRecheck;
@property NSNumber* syncType;
@property NSString* allowlistRegex;
@property NSString* blocklistRegex;
@property NSString* removableMediaAction;
@property NSArray<NSString*>* removableMediaRemountFlags;
@property NSString* encryptedRemovableMediaAction;
@property NSArray<NSString*>* encryptedRemovableMediaRemountFlags;
@property NSNumber* blockNetworkMount;
@property NSString* bannedNetworkMountBlockMessage;
@property NSArray<NSString*>* allowedNetworkMountHosts;
@property NSString* bannedBlockMessage;
@property NSString* unknownBlockMessage;
@property NSString* bannedUSBBlockMessage;
@property NSString* remountUSBBlockMessage;
@property NSNumber* enableBundles;
@property NSNumber* enableTransitiveRules;
@property NSNumber* enableAllEventUpload;
@property NSNumber* disableUnknownEventUpload;
@property NSString* overrideFileAccessAction;
@property SNTExportConfiguration* exportConfiguration;
@property NSDate* fullSyncLastSuccess;
@property NSDate* ruleSyncLastSuccess;
@property SNTModeTransition* modeTransition;
@property SNTTemporaryAdminPolicy* temporaryAdminPolicy;
@property NSString* eventDetailURL;
@property NSString* eventDetailText;
@property NSString* fileAccessEventDetailURL;
@property NSString* fileAccessEventDetailText;
@property SNTSyncNetworkExtensionSettings* networkExtensionSettings;
@property NSNumber* reconcileNetworkExtension;
@property NSArray<NSString*>* pushTokenChain;
@property NSArray<NSString*>* telemetryFilterExpressions;
@property NSArray<SNTCELFallbackRule*>* celFallbackRules;
@property NSArray<SNTProcessAnnotator*>* processAnnotators;
@property NSNumber* fullSyncInterval;
@property NSNumber* pushNotificationsFullSyncInterval;
@property NSNumber* clearSyncStateBeforeApply;
@end

SNTConfigBundle* PreflightConfigBundle(SNTSyncState* syncState) {
  SNTConfigBundle* bundle = [[SNTConfigBundle alloc] init];

  if (syncState.pushIssuerJWT.length && syncState.pushJWT.length) {
    bundle.pushTokenChain = @[ syncState.pushIssuerJWT, syncState.pushJWT ];
  }

  return bundle;
}

SNTConfigBundle* PostflightConfigBundle(SNTSyncState* syncState) {
  SNTConfigBundle* bundle = [[SNTConfigBundle alloc] init];

  bundle.clientMode = syncState.clientMode ? @(syncState.clientMode) : nil;
  bundle.executableIntegrityPolicy = syncState.executableIntegrityPolicy;
  // Always set so that Unset reaches the daemon and clears the synced value.
  bundle.disableExecutableIntegrityRecheck = @(syncState.disableExecutableIntegrityRecheck);
  bundle.syncType = syncState.syncType != SNTSyncTypeNormal ? @(SNTSyncTypeNormal) : nil;
  bundle.allowlistRegex = syncState.allowlistRegex;
  bundle.blocklistRegex = syncState.blocklistRegex;
  bundle.removableMediaAction = syncState.removableMediaAction;
  bundle.removableMediaRemountFlags = syncState.removableMediaRemountFlags;
  bundle.encryptedRemovableMediaAction = syncState.encryptedRemovableMediaAction;
  bundle.encryptedRemovableMediaRemountFlags = syncState.encryptedRemovableMediaRemountFlags;
  bundle.blockNetworkMount = syncState.blockNetworkMount;
  bundle.bannedNetworkMountBlockMessage = syncState.bannedNetworkMountBlockMessage;
  bundle.allowedNetworkMountHosts = syncState.allowedNetworkMountHosts;
  bundle.bannedBlockMessage = syncState.bannedBlockMessage;
  bundle.unknownBlockMessage = syncState.unknownBlockMessage;
  bundle.bannedUSBBlockMessage = syncState.bannedUSBBlockMessage;
  bundle.remountUSBBlockMessage = syncState.remountUSBBlockMessage;
  bundle.enableBundles = syncState.enableBundles;
  bundle.enableTransitiveRules = syncState.enableTransitiveRules;
  bundle.enableAllEventUpload = syncState.enableAllEventUpload;
  bundle.disableUnknownEventUpload = syncState.disableUnknownEventUpload;
  bundle.overrideFileAccessAction = syncState.overrideFileAccessAction;
  bundle.exportConfiguration = syncState.exportConfig;
  bundle.modeTransition = syncState.modeTransition;
  bundle.temporaryAdminPolicy = syncState.temporaryAdminPolicy;
  bundle.eventDetailURL = syncState.eventDetailURL;
  bundle.eventDetailText = syncState.eventDetailText;
  bundle.fileAccessEventDetailURL = syncState.fileAccessEventDetailURL;
  bundle.fileAccessEventDetailText = syncState.fileAccessEventDetailText;
  bundle.networkExtensionSettings = syncState.networkExtensionSettings;
  // Always set: marks the sync boundary so the daemon reconciles santanetd (settings +
  // rules) once, after both have been applied. The daemon detects what actually changed.
  bundle.reconcileNetworkExtension = @(YES);
  bundle.telemetryFilterExpressions = syncState.telemetryFilterExpressions;
  bundle.celFallbackRules = syncState.celFallbackRules;
  bundle.processAnnotators = syncState.processAnnotators;
  bundle.fullSyncInterval = syncState.fullSyncInterval;
  bundle.pushNotificationsFullSyncInterval = syncState.pushNotificationsFullSyncInterval;

  bundle.fullSyncLastSuccess = [NSDate now];

  if (syncState.syncType != SNTSyncTypeNormal) {
    bundle.clearSyncStateBeforeApply = @(YES);
  }
  if (syncState.pushIssuerJWT.length && syncState.pushJWT.length) {
    bundle.pushTokenChain = @[ syncState.pushIssuerJWT, syncState.pushJWT ];
  }

  return bundle;
}

SNTConfigBundle* RuleSyncConfigBundle() {
  SNTConfigBundle* bundle = [[SNTConfigBundle alloc] init];

  bundle.ruleSyncLastSuccess = [NSDate now];

  return bundle;
}

SNTConfigBundle* SyncTypeConfigBundle(SNTSyncType syncType) {
  SNTConfigBundle* bundle = [[SNTConfigBundle alloc] init];

  bundle.syncType = @(syncType);

  return bundle;
}
