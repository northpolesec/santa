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

#import "Source/common/SNTConfigBundle.h"

#import "Source/common/CoderMacros.h"
#import "Source/common/SNTCELFallbackRule.h"
#import "Source/common/SNTExportConfiguration.h"
#import "Source/common/SNTModeTransition.h"
#import "Source/common/SNTProcessAnnotator.h"
#import "Source/common/SNTTemporaryAdminPolicy.h"
#import "Source/common/ne/SNTSyncNetworkExtensionSettings.h"

@interface SNTConfigBundle ()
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
@property NSNumber* enableNotificationSilences;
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

@implementation SNTConfigBundle

+ (BOOL)supportsSecureCoding {
  return YES;
}

- (void)encodeWithCoder:(NSCoder*)coder {
  ENCODE(coder, clientMode);
  ENCODE(coder, executableIntegrityPolicy);
  ENCODE(coder, disableExecutableIntegrityRecheck);
  ENCODE(coder, syncType);
  ENCODE(coder, allowlistRegex);
  ENCODE(coder, blocklistRegex);
  ENCODE(coder, removableMediaAction);
  ENCODE(coder, removableMediaRemountFlags);
  ENCODE(coder, encryptedRemovableMediaAction);
  ENCODE(coder, encryptedRemovableMediaRemountFlags);
  ENCODE(coder, blockNetworkMount);
  ENCODE(coder, bannedNetworkMountBlockMessage);
  ENCODE(coder, allowedNetworkMountHosts);
  ENCODE(coder, bannedBlockMessage);
  ENCODE(coder, unknownBlockMessage);
  ENCODE(coder, bannedUSBBlockMessage);
  ENCODE(coder, remountUSBBlockMessage);
  ENCODE(coder, enableBundles);
  ENCODE(coder, enableTransitiveRules);
  ENCODE(coder, enableAllEventUpload);
  ENCODE(coder, disableUnknownEventUpload);
  ENCODE(coder, overrideFileAccessAction);
  ENCODE(coder, exportConfiguration);
  ENCODE(coder, fullSyncLastSuccess);
  ENCODE(coder, ruleSyncLastSuccess);
  ENCODE(coder, modeTransition);
  ENCODE(coder, temporaryAdminPolicy);
  ENCODE(coder, eventDetailURL);
  ENCODE(coder, eventDetailText);
  ENCODE(coder, fileAccessEventDetailURL);
  ENCODE(coder, fileAccessEventDetailText);
  ENCODE(coder, enableNotificationSilences);
  ENCODE(coder, networkExtensionSettings);
  ENCODE(coder, reconcileNetworkExtension);
  ENCODE(coder, pushTokenChain);
  ENCODE(coder, telemetryFilterExpressions);
  ENCODE(coder, celFallbackRules);
  ENCODE(coder, processAnnotators);
  ENCODE(coder, fullSyncInterval);
  ENCODE(coder, pushNotificationsFullSyncInterval);
  ENCODE(coder, clearSyncStateBeforeApply);
}

- (instancetype)initWithCoder:(NSCoder*)decoder {
  self = [super init];
  if (self) {
    DECODE(decoder, clientMode, NSNumber);
    DECODE(decoder, executableIntegrityPolicy, NSNumber);
    DECODE(decoder, disableExecutableIntegrityRecheck, NSNumber);
    DECODE(decoder, syncType, NSNumber);
    DECODE(decoder, allowlistRegex, NSString);
    DECODE(decoder, blocklistRegex, NSString);
    DECODE(decoder, removableMediaAction, NSString);
    DECODE_ARRAY(decoder, removableMediaRemountFlags, NSString);
    DECODE(decoder, encryptedRemovableMediaAction, NSString);
    DECODE_ARRAY(decoder, encryptedRemovableMediaRemountFlags, NSString);
    DECODE(decoder, blockNetworkMount, NSNumber);
    DECODE(decoder, bannedNetworkMountBlockMessage, NSString);
    DECODE_ARRAY(decoder, allowedNetworkMountHosts, NSString);
    DECODE(decoder, bannedBlockMessage, NSString);
    DECODE(decoder, unknownBlockMessage, NSString);
    DECODE(decoder, bannedUSBBlockMessage, NSString);
    DECODE(decoder, remountUSBBlockMessage, NSString);
    DECODE(decoder, enableBundles, NSNumber);
    DECODE(decoder, enableTransitiveRules, NSNumber);
    DECODE(decoder, enableAllEventUpload, NSNumber);
    DECODE(decoder, disableUnknownEventUpload, NSNumber);
    DECODE(decoder, overrideFileAccessAction, NSString);
    DECODE(decoder, exportConfiguration, SNTExportConfiguration);
    DECODE(decoder, fullSyncLastSuccess, NSDate);
    DECODE(decoder, ruleSyncLastSuccess, NSDate);
    DECODE(decoder, modeTransition, SNTModeTransition);
    DECODE(decoder, temporaryAdminPolicy, SNTTemporaryAdminPolicy);
    DECODE(decoder, eventDetailURL, NSString);
    DECODE(decoder, eventDetailText, NSString);
    DECODE(decoder, fileAccessEventDetailURL, NSString);
    DECODE(decoder, fileAccessEventDetailText, NSString);
    DECODE(decoder, enableNotificationSilences, NSNumber);
    DECODE(decoder, networkExtensionSettings, SNTSyncNetworkExtensionSettings);
    DECODE(decoder, reconcileNetworkExtension, NSNumber);
    DECODE_ARRAY(decoder, pushTokenChain, NSString);
    DECODE_ARRAY(decoder, telemetryFilterExpressions, NSString);
    DECODE_ARRAY(decoder, celFallbackRules, SNTCELFallbackRule);
    DECODE_ARRAY(decoder, processAnnotators, SNTProcessAnnotator);
    DECODE(decoder, fullSyncInterval, NSNumber);
    DECODE(decoder, pushNotificationsFullSyncInterval, NSNumber);
    DECODE(decoder, clearSyncStateBeforeApply, NSNumber);
  }
  return self;
}

- (void)clientMode:(void (^)(SNTClientMode))block {
  if (self.clientMode) {
    block((SNTClientMode)[self.clientMode integerValue]);
  }
}

- (void)executableIntegrityPolicy:(void (^)(SNTExecutableIntegrityPolicy))block {
  if (self.executableIntegrityPolicy) {
    block((SNTExecutableIntegrityPolicy)[self.executableIntegrityPolicy integerValue]);
  }
}

- (void)disableExecutableIntegrityRecheck:(void (^)(SNTSyncedBool))block {
  if (self.disableExecutableIntegrityRecheck) {
    block((SNTSyncedBool)[self.disableExecutableIntegrityRecheck integerValue]);
  }
}

- (void)syncType:(void (^)(SNTSyncType))block {
  if (self.syncType) {
    block((SNTSyncType)[self.syncType integerValue]);
  }
}

- (void)allowlistRegex:(void (^)(NSString*))block {
  if (self.allowlistRegex) {
    block(self.allowlistRegex);
  }
}

- (void)blocklistRegex:(void (^)(NSString*))block {
  if (self.blocklistRegex) {
    block(self.blocklistRegex);
  }
}

- (void)removableMediaAction:(void (^)(NSString*))block {
  if (self.removableMediaAction) {
    block(self.removableMediaAction);
  }
}

- (void)encryptedRemovableMediaAction:(void (^)(NSString*))block {
  if (self.encryptedRemovableMediaAction) {
    block(self.encryptedRemovableMediaAction);
  }
}

- (void)encryptedRemovableMediaRemountFlags:(void (^)(NSArray<NSString*>*))block {
  if (self.encryptedRemovableMediaRemountFlags) {
    block(self.encryptedRemovableMediaRemountFlags);
  }
}

- (void)removableMediaRemountFlags:(void (^)(NSArray<NSString*>*))block {
  if (self.removableMediaRemountFlags) {
    block(self.removableMediaRemountFlags);
  }
}

- (void)blockNetworkMount:(void (^)(BOOL))block {
  if (self.blockNetworkMount) {
    block([self.blockNetworkMount boolValue]);
  }
}

- (void)bannedNetworkMountBlockMessage:(void (^)(NSString*))block {
  if (self.bannedNetworkMountBlockMessage) {
    block(self.bannedNetworkMountBlockMessage);
  }
}

- (void)allowedNetworkMountHosts:(void (^)(NSArray<NSString*>*))block {
  if (self.allowedNetworkMountHosts) {
    block(self.allowedNetworkMountHosts);
  }
}

- (void)bannedBlockMessage:(void (^)(NSString*))block {
  if (self.bannedBlockMessage) {
    block(self.bannedBlockMessage);
  }
}

- (void)unknownBlockMessage:(void (^)(NSString*))block {
  if (self.unknownBlockMessage) {
    block(self.unknownBlockMessage);
  }
}

- (void)bannedUSBBlockMessage:(void (^)(NSString*))block {
  if (self.bannedUSBBlockMessage) {
    block(self.bannedUSBBlockMessage);
  }
}

- (void)remountUSBBlockMessage:(void (^)(NSString*))block {
  if (self.remountUSBBlockMessage) {
    block(self.remountUSBBlockMessage);
  }
}

- (void)enableBundles:(void (^)(BOOL))block {
  if (self.enableBundles) {
    block([self.enableBundles boolValue]);
  }
}

- (void)enableTransitiveRules:(void (^)(BOOL))block {
  if (self.enableTransitiveRules) {
    block([self.enableTransitiveRules boolValue]);
  }
}

- (void)enableAllEventUpload:(void (^)(BOOL))block {
  if (self.enableAllEventUpload) {
    block([self.enableAllEventUpload boolValue]);
  }
}

- (void)disableUnknownEventUpload:(void (^)(BOOL))block {
  if (self.disableUnknownEventUpload) {
    block([self.disableUnknownEventUpload boolValue]);
  }
}

- (void)overrideFileAccessAction:(void (^)(NSString*))block {
  if (self.overrideFileAccessAction) {
    block(self.overrideFileAccessAction);
  }
}

- (void)exportConfiguration:(void (^)(SNTExportConfiguration*))block {
  if (self.exportConfiguration) {
    block(self.exportConfiguration);
  }
}

- (void)fullSyncLastSuccess:(void (^)(NSDate*))block {
  if (self.fullSyncLastSuccess) {
    block(self.fullSyncLastSuccess);
  }
}
- (void)ruleSyncLastSuccess:(void (^)(NSDate*))block {
  if (self.ruleSyncLastSuccess) {
    block(self.ruleSyncLastSuccess);
  }
}

- (void)modeTransition:(void (^)(SNTModeTransition*))block {
  if (self.modeTransition) {
    block(self.modeTransition);
  }
}

- (void)temporaryAdminPolicy:(void (^)(SNTTemporaryAdminPolicy*))block {
  if (self.temporaryAdminPolicy) {
    block(self.temporaryAdminPolicy);
  }
}

- (void)eventDetailURL:(void (^)(NSString*))block {
  if (self.eventDetailURL) {
    block(self.eventDetailURL);
  }
}

- (void)eventDetailText:(void (^)(NSString*))block {
  if (self.eventDetailText) {
    block(self.eventDetailText);
  }
}

- (void)fileAccessEventDetailURL:(void (^)(NSString*))block {
  if (self.fileAccessEventDetailURL) {
    block(self.fileAccessEventDetailURL);
  }
}

- (void)fileAccessEventDetailText:(void (^)(NSString*))block {
  if (self.fileAccessEventDetailText) {
    block(self.fileAccessEventDetailText);
  }
}

- (void)enableNotificationSilences:(void (^)(BOOL))block {
  if (self.enableNotificationSilences) {
    block([self.enableNotificationSilences boolValue]);
  }
}

- (void)networkExtensionSettings:(void (^)(SNTSyncNetworkExtensionSettings*))block {
  if (self.networkExtensionSettings) {
    block(self.networkExtensionSettings);
  }
}

- (void)reconcileNetworkExtension:(void (^)(BOOL))block {
  if (self.reconcileNetworkExtension) {
    block([self.reconcileNetworkExtension boolValue]);
  }
}

- (void)pushTokenChain:(void (^)(NSArray<NSString*>*))block {
  if (self.pushTokenChain) {
    block(self.pushTokenChain);
  }
}

- (void)telemetryFilterExpressions:(void (^)(NSArray<NSString*>*))block {
  if (self.telemetryFilterExpressions) {
    block(self.telemetryFilterExpressions);
  }
}

- (void)processAnnotators:(void (^)(NSArray<SNTProcessAnnotator*>*))block {
  if (self.processAnnotators) block(self.processAnnotators);
}

- (void)celFallbackRules:(void (^)(NSArray<SNTCELFallbackRule*>*))block {
  if (self.celFallbackRules) {
    block(self.celFallbackRules);
  }
}

- (void)fullSyncInterval:(void (^)(NSUInteger))block {
  if (self.fullSyncInterval) {
    block([self.fullSyncInterval unsignedIntegerValue]);
  }
}

- (void)pushNotificationsFullSyncInterval:(void (^)(NSUInteger))block {
  if (self.pushNotificationsFullSyncInterval) {
    block([self.pushNotificationsFullSyncInterval unsignedIntegerValue]);
  }
}

- (void)clearSyncStateBeforeApply:(void (^)(BOOL))block {
  if (self.clearSyncStateBeforeApply) {
    block([self.clearSyncStateBeforeApply boolValue]);
  }
}

@end
