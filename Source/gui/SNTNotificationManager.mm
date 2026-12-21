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

#import "Source/gui/SNTNotificationManager.h"

#import <Foundation/Foundation.h>
#import <UserNotifications/UserNotifications.h>
#include <sys/qos.h>

#import "Source/common/MOLCertificate.h"
#import "Source/common/MOLXPCConnection.h"
#import "Source/common/SNTBlockMessage.h"
#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTConfigState.h"
#import "Source/common/SNTConfigurator.h"
#import "Source/common/SNTDeviceEvent.h"
#import "Source/common/SNTLogging.h"
#import "Source/common/SNTStoredExecutionEvent.h"
#import "Source/common/SNTStoredFileAccessEvent.h"
#import "Source/common/SNTStoredNetworkFlowEvent.h"
#import "Source/common/SNTStoredNetworkMountEvent.h"
#import "Source/common/SNTStrengthify.h"
#import "Source/common/SNTSyncConstants.h"
#import "Source/common/SNTTimedRuleKillDetails.h"
#import "Source/common/SNTXPCControlInterface.h"
#import "Source/common/SNTXPCSyncServiceInterface.h"
#import "Source/gui/SNTAuthorizationHelper.h"
#import "Source/gui/SNTBinaryMessageWindowController.h"
#import "Source/gui/SNTBinaryMessageWindowView-Swift.h"
#import "Source/gui/SNTDeviceMessageWindowController.h"
#import "Source/gui/SNTFileAccessMessageWindowController.h"
#import "Source/gui/SNTMessageWindowController.h"
#import "Source/gui/SNTNetworkFlowMessageWindowController.h"
#import "Source/gui/SNTNetworkMountMessageWindowController.h"
#import "Source/gui/SNTStatusItemManager.h"
#import "Source/gui/SNTTimedRuleKillMessageWindowController.h"
#import "src/santanetd/SNDFilterConfigurationHelper.h"

@interface SNTNotificationManager ()

///  The currently displayed notification
@property SNTMessageWindowController* currentWindowController;

///  The queue of pending notifications
@property(readonly) NSMutableArray* pendingNotifications;

// A serial queue for holding hashBundleBinaries requests
@property dispatch_queue_t hashBundleBinariesQueue;

// Timer for temporary monitor mode countdown
@property(atomic, strong) NSTimer* temporaryMonitorModeTimer;
@property(atomic, strong) NSDate* temporaryMonitorModeExpiration;

@end

@implementation SNTNotificationManager

static NSString* const silencedNotificationsKey = @"SilencedNotifications";

- (instancetype)init {
  self = [super init];
  if (self) {
    _pendingNotifications = [[NSMutableArray alloc] init];
    _hashBundleBinariesQueue = dispatch_queue_create("com.northpolesec.santagui.hashbundlebinaries",
                                                     DISPATCH_QUEUE_SERIAL);
  }
  return self;
}

- (void)windowDidCloseSilenceHash:(NSString*)hash withInterval:(NSTimeInterval)interval {
  if (hash) {
    NSDate* d = [[NSDate date] dateByAddingTimeInterval:interval];
    [self updateSilenceDate:d forHash:hash];
  }

  [self.currentWindowController.bundleListener invalidate];
  [self.pendingNotifications removeObject:self.currentWindowController];
  self.currentWindowController = nil;
  if (self.pendingNotifications.count) [self showQueuedWindow];
}

- (void)updateSilenceDate:(NSDate*)date forHash:(NSString*)hash {
  NSUserDefaults* ud = [NSUserDefaults standardUserDefaults];
  NSMutableDictionary* d = [[ud objectForKey:silencedNotificationsKey] mutableCopy];
  if (!d) d = [NSMutableDictionary dictionary];
  if (date) {
    d[hash] = date;
  } else {
    [d removeObjectForKey:hash];
  }
  [ud setObject:d forKey:silencedNotificationsKey];
}

- (BOOL)notificationAlreadyQueued:(SNTMessageWindowController*)pendingMsg {
  for (SNTMessageWindowController* msg in self.pendingNotifications) {
    if ([[msg queueDedupeHash] isEqual:[pendingMsg queueDedupeHash]]) return YES;
  }
  return NO;
}

- (BOOL)shouldQueueMessage:(SNTMessageWindowController*)pendingMsg
            enableSilences:(BOOL)enableSilences {
  if ([SNTConfigurator configurator].enableSilentMode) return NO;
  if ([self notificationAlreadyQueued:pendingMsg]) return NO;
  if (!enableSilences) return YES;

  // See if this message has been user-silenced.
  NSString* messageHash = [pendingMsg messageHash];
  NSUserDefaults* ud = [NSUserDefaults standardUserDefaults];
  NSDate* silenceDate = [ud objectForKey:silencedNotificationsKey][messageHash];
  if ([silenceDate isKindOfClass:[NSDate class]]) {
    switch ([silenceDate compare:[NSDate date]]) {
      case NSOrderedDescending:
        LOGI(@"Notification silence: dropping notification for %@", messageHash);
        return NO;
      case NSOrderedAscending:
        LOGI(@"Notification silence: silence has expired, deleting");
        [self updateSilenceDate:nil forHash:messageHash];
        break;
      default: break;
    }
  }

  return YES;
}

- (void)queueMessage:(SNTMessageWindowController*)pendingMsg enableSilences:(BOOL)enableSilences {
  // Post a distributed notification, regardless of queue state.
  [self postDistributedNotification:pendingMsg];

  dispatch_async(dispatch_get_main_queue(), ^{
    // If a window is not shown, reply back to the daemon immediately.
    if (![self shouldQueueMessage:pendingMsg enableSilences:enableSilences]) {
      [pendingMsg replyNo];
      return;
    }

    pendingMsg.delegate = self;
    [self.pendingNotifications addObject:pendingMsg];

    if (!self.currentWindowController) {
      [self showQueuedWindow];
    }
  });
}

// For blocked execution and file access notifications, post an
// NSDistributedNotificationCenter notification with the important details from
// the stored event. Distributed notifications are system-wide broadcasts that
// can be sent by apps and observed from separate processes. This allows users
// of Santa to write tools that perform actions when we block, such as trigger
// management tools or display an enterprise-specific UI (which is particularly
// useful when combined with the EnableSilentMode configuration option, to
// disable Santa's standard UI).
- (void)postDistributedNotification:(SNTMessageWindowController*)pendingMsg {
  if ([pendingMsg isKindOfClass:[SNTBinaryMessageWindowController class]]) {
    return [self postBinaryDistributedNotification:(SNTBinaryMessageWindowController*)pendingMsg];
  } else if ([pendingMsg isKindOfClass:[SNTFileAccessMessageWindowController class]]) {
    return [self
        postFileAccessDistributedNotification:(SNTFileAccessMessageWindowController*)pendingMsg];
  }
  return;
}

- (void)postBinaryDistributedNotification:(SNTBinaryMessageWindowController*)wc {
  NSMutableArray<NSDictionary*>* signingChain =
      [NSMutableArray arrayWithCapacity:wc.event.signingChain.count];
  for (MOLCertificate* cert in wc.event.signingChain) {
    [signingChain addObject:@{
      kCertSHA256 : cert.SHA256 ?: @"",
      kCertCN : cert.commonName ?: @"",
      kCertOrg : cert.orgName ?: @"",
      kCertOU : cert.orgUnit ?: @"",
      kCertValidFrom : @([cert.validFrom timeIntervalSince1970]) ?: @0,
      kCertValidUntil : @([cert.validUntil timeIntervalSince1970]) ?: @0,
    }];
  }
  // When kIdentityUnverified is set, the on-disk hash, bundle keys and signing
  // chain may not match what ran.
  NSDictionary* userInfo = @{
    kFileSHA256 : wc.event.fileSHA256 ?: @"",
    kFilePath : wc.event.filePath ?: @"",
    kIdentityUnverified : @(wc.event.identityUnverified),
    kFileBundleName : wc.event.fileBundleName ?: @"",
    kFileBundleID : wc.event.fileBundleID ?: @"",
    kFileBundleVersion : wc.event.fileBundleVersion ?: @"",
    kFileBundleShortVersionString : wc.event.fileBundleVersionString ?: @"",
    kTeamID : wc.event.teamID ?: @"",
    kExecutingUser : wc.event.executingUser ?: @"",
    kExecutionTime : @([wc.event.occurrenceDate timeIntervalSince1970]) ?: @0,
    kPID : wc.event.pid ?: @0,
    kPPID : wc.event.ppid ?: @0,
    kParentName : wc.event.parentName ?: @"",
    kSigningChain : signingChain,
  };

  NSDistributedNotificationCenter* dc = [NSDistributedNotificationCenter defaultCenter];
  [dc postNotificationName:@"com.northpolesec.santa.notification.blockedeexecution"
                    object:@"com.northpolesec.santa"
                  userInfo:userInfo
        deliverImmediately:YES];
}

- (void)postFileAccessDistributedNotification:(SNTFileAccessMessageWindowController*)wc {
  NSDictionary* userInfo = @{
    kFileSHA256 : wc.event.process.fileSHA256 ?: @"",
    kFilePath : wc.event.process.filePath ?: @"",
    kTeamID : wc.event.process.teamID ?: @"",
    kExecutingUser : wc.event.process.executingUser ?: @"",
    kExecutionTime : @([wc.event.occurrenceDate timeIntervalSince1970]) ?: @0,
    kPID : wc.event.process.pid ?: @0,
    kPPID : wc.event.process.parent.pid ?: @0,
    kParentName : wc.event.process.parent.filePath.lastPathComponent ?: @"",

    @"accessed_path" : wc.event.accessedPath ?: @"",
    @"rule_name" : wc.event.ruleName ?: @"",
    @"rule_version" : wc.event.ruleVersion ?: @"",
  };

  NSDistributedNotificationCenter* dc = [NSDistributedNotificationCenter defaultCenter];
  [dc postNotificationName:@"com.northpolesec.santa.notification.blockedfileaccess"
                    object:@"com.northpolesec.santa"
                  userInfo:userInfo
        deliverImmediately:YES];
}

- (void)showQueuedWindow {
  // Notifications arrive on a background thread but UI updates must happen on the main thread.
  // This includes making windows.
  dispatch_async(dispatch_get_main_queue(), ^{
    // If a notification isn't currently being displayed, display the incoming one.
    // This check will generally be redundant, as we'd generally want to check this prior to
    // starting work on the main thread.
    if (!self.currentWindowController) {
      self.currentWindowController = [self.pendingNotifications firstObject];
      [self.currentWindowController showWindow:self];

      if ([self.currentWindowController isKindOfClass:[SNTBinaryMessageWindowController class]]) {
        SNTBinaryMessageWindowController* controller =
            (SNTBinaryMessageWindowController*)self.currentWindowController;
        if (controller.event.needsBundleHash) {
          dispatch_async(self.hashBundleBinariesQueue, ^{
            [self hashBundleBinariesForEvent:controller.event withController:controller];
          });
        }
      }
    }
  });
}

- (NSXPCListener*)newBundleProgressListener {
  return [NSXPCListener anonymousListener];
}

- (void)hashBundleBinariesForEvent:(SNTStoredExecutionEvent*)event
                    withController:(SNTBinaryMessageWindowController*)withController {
  // bundleProgress is an ObservableObject driving SwiftUI; this runs on hashBundleBinariesQueue,
  // and publishing a change off the main thread mutates the view graph from under the renderer.
  // Every other writer (-updateCountsForEvent:..., -updateBlockNotification:...) already hops.
  dispatch_async(dispatch_get_main_queue(), ^{
    withController.bundleProgress.label = @"Searching for files...";
  });

  dispatch_semaphore_t sema = dispatch_semaphore_create(0);
  MOLXPCConnection* bc = [SNTXPCBundleServiceInterface configuredConnection];
  bc.acceptedHandler = ^{
    dispatch_semaphore_signal(sema);
  };
  // A service that dies mid-hash never replies, so stop the dialog searching. XPC then drops the
  // pending reply, which is all that otherwise keeps bc alive, so the handler holds bc until it
  // has run.
  __block MOLXPCConnection* keepAlive = bc;
  bc.invalidationHandler = ^{
    [withController updateBlockNotification:event withBundleHash:nil];
    keepAlive = nil;
  };
  [bc resume];

  // Wait a max of 5 secs for the bundle service
  // Otherwise abandon bundle hashing and display the blockable event.
  if (dispatch_semaphore_wait(sema, dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC))) {
    [withController updateBlockNotification:event withBundleHash:nil];
    LOGE(@"Timeout connecting to bundle service");
    return;
  }

  NSXPCListener* al = [self newBundleProgressListener];
  MOLXPCConnection* pl = [[MOLXPCConnection alloc] initServerWithListener:al];
  pl.exportedObject = self;
  pl.privilegedInterface =
      [NSXPCInterface interfaceWithProtocol:@protocol(SNTBundleServiceProgressXPC)];
  [pl resume];
  // The dialog may have been dismissed while connecting, and another may be current. Only the
  // dialog this hash is for may hold the listener; invalidating it otherwise cancels the hashing.
  dispatch_async(dispatch_get_main_queue(), ^{
    if (withController == self.currentWindowController) {
      withController.bundleListener = pl;
    } else {
      [pl invalidate];
    }
  });

  // NSProgress becomes current for this thread. XPC messages vend a child node to the receiver.
  [withController.progress becomeCurrentWithPendingUnitCount:100];

  // Start hashing. Progress is reported to the root NSProgress
  // (currentWindowController.progress).
  [[bc remoteObjectProxy]
      hashBundleBinariesForEvent:event
                        listener:al.endpoint
                           reply:^(NSString* bh, NSArray<SNTStoredExecutionEvent*>* events,
                                   NSNumber* ms) {
                             // Our own invalidate is not a crash, and the handler's nil hash
                             // would replace bh.
                             bc.invalidationHandler = nil;
                             [bc invalidate];

                             // Revert to displaying the blockable event if we fail to calculate the
                             // bundle hash
                             if (!bh)
                               return [withController updateBlockNotification:event
                                                               withBundleHash:nil];

                             event.fileBundleHash = bh;
                             event.fileBundleBinaryCount = @(events.count);
                             event.fileBundleHashMilliseconds = ms;
                             event.fileBundleExecutableRelPath =
                                 [events.firstObject fileBundleExecutableRelPath];
                             for (SNTStoredExecutionEvent* se in events) {
                               se.fileBundleHash = bh;
                               se.fileBundleBinaryCount = @(events.count);
                               se.fileBundleHashMilliseconds = ms;
                             }

                             // Send the results to santad. It will decide if they need to be
                             // synced.
                             MOLXPCConnection* daemonConn =
                                 [SNTXPCControlInterface configuredConnection];
                             [daemonConn resume];
                             [[daemonConn remoteObjectProxy] syncBundleEvent:event
                                                               relatedEvents:events];
                             [daemonConn invalidate];

                             // Update the UI with the bundle hash. Also make the openEventButton
                             // available.
                             [withController updateBlockNotification:event withBundleHash:bh];
                           }];

  [withController.progress resignCurrent];
}

#pragma mark SNTNotifierXPC protocol methods

- (void)postClientModeNotification:(SNTClientMode)clientmode {
  if ([SNTConfigurator configurator].enableSilentMode) return;

  UNUserNotificationCenter* un = [UNUserNotificationCenter currentNotificationCenter];

  UNMutableNotificationContent* content = [[UNMutableNotificationContent alloc] init];
  content.title = @"Santa";

  switch (clientmode) {
    case SNTClientModeMonitor: {
      content.body =
          NSLocalizedString(@"Switching into Monitor mode", @"Client mode change: MONITOR");
      NSString* customMsg = [[SNTConfigurator configurator] modeNotificationMonitor];
      if (!customMsg) break;
      // If a custom message is added but as an empty string, disable notifications.
      if (!customMsg.length) return;

      content.body = [SNTBlockMessage stringFromHTML:customMsg];
      break;
    }
    case SNTClientModeLockdown: {
      content.body =
          NSLocalizedString(@"Switching into Lockdown mode", @"Client mode change: LOCKDOWN");
      NSString* customMsg = [[SNTConfigurator configurator] modeNotificationLockdown];
      if (!customMsg) break;
      // If a custom message is added but as an empty string, disable notifications.
      if (!customMsg.length) return;

      content.body = [SNTBlockMessage stringFromHTML:customMsg];
      break;
    }
    case SNTClientModeStandalone: {
      content.body =
          NSLocalizedString(@"Switching into Standalone mode", @"Client mode change: STANDALONE");
      NSString* customMsg = [[SNTConfigurator configurator] modeNotificationStandalone];
      if (!customMsg) break;
      // If a custom message is added but as an empty string, disable notifications.
      if (!customMsg.length) return;

      content.body = [SNTBlockMessage stringFromHTML:customMsg];
      break;
    }
    default: return;
  }

  UNNotificationRequest* req =
      [UNNotificationRequest requestWithIdentifier:@"clientModeNotification"
                                           content:content
                                           trigger:nil];

  [un addNotificationRequest:req withCompletionHandler:nil];
}

- (void)postRuleSyncNotificationForApplication:(NSString*)app {
  if ([SNTConfigurator configurator].enableSilentMode) return;

  UNUserNotificationCenter* un = [UNUserNotificationCenter currentNotificationCenter];

  UNMutableNotificationContent* content = [[UNMutableNotificationContent alloc] init];
  content.title = @"Santa";
  content.body =
      app ? [NSString stringWithFormat:
                          NSLocalizedString(
                              @"%@ can now be run",
                              @"Notification message shown when a known app has been unblocked"),
                          app]
          : NSLocalizedString(@"Requested application can now be run",
                              @"Notification message shown when an unknown app has been unblocked");

  NSString* identifier = [NSString stringWithFormat:@"ruleSyncNotification_%@", content.body];

  UNNotificationRequest* req = [UNNotificationRequest requestWithIdentifier:identifier
                                                                    content:content
                                                                    trigger:nil];

  [un addNotificationRequest:req withCompletionHandler:nil];
}

// A window, not a UNUserNotificationCenter banner: Do Not Disturb and Focus
// modes suppress banners, and a warning that something is about to be quit must
// not be dropped that way.
- (void)postTimedRuleKillNotification:(SNTTimedRuleKillDetails*)details {
  // Length, not just nil: an empty name has no identity, so its window would
  // both read absurdly and defeat the queue's dedup, stacking one focus-stealing
  // window per repeated call. Logged like the other bad-input bails here, so a
  // daemon-side regression is visible instead of silently dropping warnings.
  //
  // Nil details bail here too: application and deadline are declared nonnull but
  // arrive through initWithCoder:, which cannot enforce that, and the Swift view
  // reads both as non-optional.
  if (!details.application.length || !details.deadline) {
    LOGI(@"Error: Missing application name or deadline in message received from daemon!");
    return;
  }

  SNTTimedRuleKillMessageWindowController* pendingMsg =
      [[SNTTimedRuleKillMessageWindowController alloc] initWithDetails:details];

  // Silences are a block-event feature: a warning that an application is about
  // to be quit is not something a user should be able to turn off per
  // application. Silent mode still suppresses it, through the queue's own check.
  [self queueMessage:pendingMsg enableSilences:NO];
}

- (void)postBlockNotification:(SNTStoredExecutionEvent*)event
            withCustomMessage:(NSString*)message
                    customURL:(NSString*)url
        eventDetailButtonText:(NSString*)eventDetailButtonText
                  configState:(SNTConfigState*)configState
                     andReply:(void (^)(BOOL))replyBlock {
  if (!event) {
    LOGI(@"Error: Missing event object in message received from daemon!");
    if (replyBlock) replyBlock(NO);
    return;
  }

  SNTBinaryMessageWindowController* pendingMsg =
      [[SNTBinaryMessageWindowController alloc] initWithEvent:event
                                                    customMsg:message
                                                    customURL:url
                                        eventDetailButtonText:eventDetailButtonText
                                                  configState:configState
                                                        reply:replyBlock];

  [self queueMessage:pendingMsg enableSilences:configState.enableNotificationSilences];
}

- (void)postUSBBlockNotification:(SNTDeviceEvent*)event
                    configBundle:(SNTConfigBundle*)configBundle {
  if (!event) {
    LOGI(@"Error: Missing event object in message received from daemon!");
    return;
  }
  SNTDeviceMessageWindowController* pendingMsg =
      [[SNTDeviceMessageWindowController alloc] initWithEvent:event configBundle:configBundle];

  __block BOOL enableSilences = YES;
  [configBundle enableNotificationSilences:^(BOOL val) {
    enableSilences = val;
  }];
  [self queueMessage:pendingMsg enableSilences:enableSilences];
}

- (void)postNetworkMountNotification:(SNTStoredNetworkMountEvent*)event
                        configBundle:(SNTConfigBundle*)configBundle {
  if (!event) {
    LOGI(@"Error: Missing event object in message received from daemon!");
    return;
  }

  SNTNetworkMountMessageWindowController* pendingMsg =
      [[SNTNetworkMountMessageWindowController alloc] initWithEvent:event
                                                       configBundle:configBundle];

  __block BOOL enableSilences = YES;
  [configBundle enableNotificationSilences:^(BOOL val) {
    enableSilences = val;
  }];
  [self queueMessage:pendingMsg enableSilences:enableSilences];
}

- (void)postFileAccessBlockNotification:(SNTStoredFileAccessEvent*)event
                          customMessage:(NSString*)message
                              customURL:(NSString*)url
                             customText:(NSString*)text
                            configState:(SNTConfigState*)configState {
  if (!event) {
    LOGI(@"Error: Missing event object in message received from daemon!");
    return;
  }

  SNTFileAccessMessageWindowController* pendingMsg =
      [[SNTFileAccessMessageWindowController alloc] initWithEvent:event
                                                    customMessage:message
                                                        customURL:url
                                                       customText:text
                                                      configState:configState];

  [self queueMessage:pendingMsg enableSilences:YES];
}

- (void)postNetworkFlowBlockNotification:(SNTStoredNetworkFlowEvent*)event
                            configBundle:(SNTConfigBundle*)configBundle {
  if (!event) {
    LOGI(@"Error: Missing event object in message received from daemon!");
    return;
  }

  SNTNetworkFlowMessageWindowController* pendingMsg =
      [[SNTNetworkFlowMessageWindowController alloc] initWithEvent:event configBundle:configBundle];

  __block BOOL enableSilences = YES;
  [configBundle enableNotificationSilences:^(BOOL val) {
    enableSilences = val;
  }];
  [self queueMessage:pendingMsg enableSilences:enableSilences];
}

- (void)authorizeTemporaryMonitorMode:(void (^)(BOOL authenticated))reply {
  [SNTAuthorizationHelper authorizeTemporaryMonitorModeWithReplyBlock:reply];
}

// Daemon-pushed timed-mode updates (enter/leave/availability, Monitor and Admin) arrive on the
// notifier XPC connection's background delivery queue. Each forwards into SNTStatusItemManager,
// which mutates AppKit menu state -- and mutating a menu item's visibility while the status menu is
// open forces a live popup-window resize that traps ("Must only be used from the main thread") when
// done off the main thread. Marshal them to the main thread, mirroring the notification-window
// handlers above (queueMessage:/showQueuedWindow:).
- (void)enterTemporaryMonitorMode:(NSDate*)expiration {
  dispatch_async(dispatch_get_main_queue(), ^{
    [self.statusItemManager enterMonitorModeWithExpiration:expiration];
  });
}

- (void)leaveTemporaryMonitorMode {
  dispatch_async(dispatch_get_main_queue(), ^{
    [self.statusItemManager leaveMonitorMode];
  });
}

- (void)temporaryMonitorModePolicyAvailable:(BOOL)available {
  dispatch_async(dispatch_get_main_queue(), ^{
    [self.statusItemManager setTemporaryMonitorModePolicyAvailable:available];
  });
}

- (void)authorizeTemporaryAdminModeRequiringJustification:(BOOL)requireJustification
                                                    reply:(void (^)(BOOL authenticated,
                                                                    NSString* reason))reply {
  // The daemon passes through the policy's requireJustification flag; only prompt for a
  // reason when the policy calls for one. The daemon still enforces the requirement
  // (an empty reason is rejected with TAMJustificationRequired).
  [SNTAuthorizationHelper authorizeTemporaryAdminModeRequiringJustification:requireJustification
                                                                 replyBlock:reply];
}

- (void)enterTemporaryAdminMode:(NSDate*)expiration {
  dispatch_async(dispatch_get_main_queue(), ^{
    [self.statusItemManager enterAdminModeWithExpiration:expiration];
  });
}

- (void)leaveTemporaryAdminMode {
  dispatch_async(dispatch_get_main_queue(), ^{
    [self.statusItemManager leaveAdminMode];
  });
}

- (void)temporaryAdminModeAvailable:(BOOL)available {
  dispatch_async(dispatch_get_main_queue(), ^{
    [self.statusItemManager setTemporaryAdminModeAvailable:available];
  });
}

- (void)setNetworkExtensionFilterEnabled:(BOOL)enabled reply:(void (^)(BOOL success))reply {
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    BOOL success = [SNDFilterConfigurationHelper setFilterEnabled:enabled];
    reply(success);
  });
}

#pragma mark SNTBundleServiceProgressXPC protocol methods

- (void)updateCountsForEvent:(SNTStoredExecutionEvent*)event
                 binaryCount:(uint64_t)binaryCount
                   fileCount:(uint64_t)fileCount
                 hashedCount:(uint64_t)hashedCount {
  if ([self.currentWindowController isKindOfClass:[SNTBinaryMessageWindowController class]]) {
    SNTBinaryMessageWindowController* controller =
        (SNTBinaryMessageWindowController*)self.currentWindowController;

    __block uint64_t guiFileCount = fileCount;
    if ([controller.event.idx isEqual:event.idx]) {
      dispatch_async(dispatch_get_main_queue(), ^{
        // Ensure that the file count is always at least equal the binary count.
        // In rare cases we can receive 1 binary and 0 files, which looks silly.
        if (binaryCount > guiFileCount) {
          guiFileCount = binaryCount;
        }

        NSString* fileLabel =
            [NSString stringWithFormat:@"%llu binaries / %llu files", binaryCount, guiFileCount];
        NSString* hashedLabel =
            [NSString stringWithFormat:@"%llu hashed / %llu binaries", hashedCount, binaryCount];
        controller.bundleProgress.label = hashedCount ? hashedLabel : fileLabel;
      });
    }
  }
}

@end
