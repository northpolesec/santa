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

#import "Source/common/SNTTimedSessionAuditEvent.h"

// Reason for entering temporary Monitor Mode.
typedef NS_ENUM(NSInteger, SNTTemporaryMonitorModeEnterReason) {
  // On demand request by the user for a new temporary Monitor Mode session.
  SNTTemporaryMonitorModeEnterReasonOnDemand,

  // On demand request by the user, changing the timing parameters
  // of the existing temporary Monitor Mode session.
  SNTTemporaryMonitorModeEnterReasonOnDemandRefresh,

  // The Santa daemon was restarted but a previously existing temporary
  // Monitor Mode session was still active.
  SNTTemporaryMonitorModeEnterReasonRestart,
};

// Reason for leaving temporary Monitor Mode.
typedef NS_ENUM(NSInteger, SNTTemporaryMonitorModeLeaveReason) {
  // The requested duration expired.
  SNTTemporaryMonitorModeLeaveReasonSessionExpired,

  // The user manually ended the session.
  SNTTemporaryMonitorModeLeaveReasonCancelled,

  // The server revoked the machine's eligibility for temporary Monitor
  // Mode and an existing session was terminated.
  SNTTemporaryMonitorModeLeaveReasonRevoked,

  // The machine's SyncBaseURL configuration changed which cancelled
  // an active session.
  SNTTemporaryMonitorModeLeaveReasonSyncServerChanged,

  // The machine rebooted and the previous session is no longer applicable
  SNTTemporaryMonitorModeLeaveReasonReboot,

  // A still-valid session's effect could not be re-applied at daemon restart.
  // Not reachable for temporary Monitor Mode (its effect is always re-applied
  // on restart); defined for symmetry with the shared TimedSyncSession restart
  // path. Reported upstream with no specific reason.
  SNTTemporaryMonitorModeLeaveReasonUnspecified,

  // The base (policy) client mode changed to something other than Lockdown,
  // making an active temporary Monitor Mode session redundant. Ends the session
  // without revoking eligibility. Appended after the values above (rather than
  // inserted) so their raw ordinals stay stable across upgrades: the reason is
  // persisted as an integer in the on-disk events database.
  SNTTemporaryMonitorModeLeaveReasonClientModeChanged,
};

// Represents a temporary Monitor Mode audit event stored in the events database.
// This class is not meant to be directly instantiated. Use derived classes instead.
@interface SNTStoredTemporaryMonitorModeAuditEvent : SNTTimedSessionAuditEvent <NSSecureCoding>
@end

//
// Enter Audit event
//
@interface SNTStoredTemporaryMonitorModeEnterAuditEvent
    : SNTStoredTemporaryMonitorModeAuditEvent <NSSecureCoding>

@property(readonly) uint32_t seconds;
@property(readonly) SNTTemporaryMonitorModeEnterReason reason;

- (instancetype)initWithUUID:(NSString*)uuid
                     seconds:(uint32_t)seconds
                      reason:(SNTTemporaryMonitorModeEnterReason)reason;
- (instancetype)init NS_UNAVAILABLE;

@end

//
// Leave audit event
//
@interface SNTStoredTemporaryMonitorModeLeaveAuditEvent
    : SNTStoredTemporaryMonitorModeAuditEvent <NSSecureCoding>

@property(readonly) SNTTemporaryMonitorModeLeaveReason reason;

- (instancetype)initWithUUID:(NSString*)uuid reason:(SNTTemporaryMonitorModeLeaveReason)reason;
- (instancetype)init NS_UNAVAILABLE;

@end
