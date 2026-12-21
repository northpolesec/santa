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

#import "Source/common/SNTStoredExecutionEvent.h"

#import "Source/common/CertificateHelpers.h"
#import "Source/common/CoderMacros.h"
#import "Source/common/MOLCertificate.h"
#import "Source/common/MOLCodesignChecker.h"
#import "Source/common/SNTFileInfo.h"
#import "Source/common/SigningIDHelpers.h"

@implementation SNTStoredExecutionEvent

- (nullable instancetype)initWithFileInfo:(nullable SNTFileInfo*)fileInfo {
  self = [super init];
  if (self) {
    _filePath = fileInfo.path;
    _fileSHA256 = fileInfo.SHA256;
    NSError* csError;
    MOLCodesignChecker* cs = [fileInfo codesignCheckerWithError:&csError];
    if (csError) {
      _signingStatus =
          (csError.code == errSecCSUnsigned) ? SNTSigningStatusUnsigned : SNTSigningStatusInvalid;
      return self;
    }
    _signingChain = cs.certificates;
    _cdhash = cs.cdhash;
    _teamID = cs.teamID;
    _signingID = FormatSigningID(cs);
    _entitlements = cs.entitlements;
    _secureSigningTime = cs.secureSigningTime;
    _signingTime = cs.signingTime;
    _signingStatus = SigningStatus(cs, csError);
  }
  return self;
}

+ (BOOL)supportsSecureCoding {
  return YES;
}

- (void)encodeWithCoder:(NSCoder*)coder {
  [super encodeWithCoder:coder];
  ENCODE(coder, fileSHA256);
  ENCODE(coder, filePath);

  ENCODE_BOXABLE(coder, needsBundleHash);
  ENCODE(coder, fileBundleHash);
  ENCODE(coder, fileBundleHashMilliseconds);
  ENCODE(coder, fileBundleBinaryCount);
  ENCODE(coder, fileBundleName);
  ENCODE(coder, fileBundlePath);
  ENCODE(coder, fileBundleExecutableRelPath);
  ENCODE(coder, fileBundleID);
  ENCODE(coder, fileBundleVersion);
  ENCODE(coder, fileBundleVersionString);
  ENCODE(coder, fileBundleCategory);

  ENCODE(coder, signingChain);
  ENCODE(coder, teamID);
  ENCODE(coder, signingID);
  ENCODE(coder, cdhash);
  ENCODE_BOXABLE(coder, codesigningFlags);
  ENCODE_BOXABLE(coder, signingStatus);
  ENCODE(coder, entitlements);
  ENCODE_BOXABLE(coder, entitlementsFiltered);
  ENCODE(coder, secureSigningTime);
  ENCODE(coder, signingTime);

  ENCODE(coder, executingUser);
  ENCODE_BOXABLE(coder, decision);
  ENCODE_BOXABLE(coder, auditReturn);
  ENCODE_BOXABLE(coder, identityUnverified);
  ENCODE_BOXABLE(coder, identityVendorMatched);
  ENCODE_BOXABLE(coder, holdAndAsk);
  ENCODE_BOXABLE(coder, silentAuthorization);
  ENCODE_BOXABLE(coder, authorizationMethod);
  ENCODE_BOXABLE(coder, seatbeltRequired);
  ENCODE_BOXABLE(coder, staticRule);
  ENCODE_BOXABLE(coder, ruleId);
  ENCODE(coder, pid);
  ENCODE(coder, ppid);
  ENCODE(coder, parentName);

  ENCODE(coder, loggedInUsers);
  ENCODE(coder, currentSessions);
  ENCODE(coder, annotations);

  ENCODE(coder, quarantineDataURL);
  ENCODE(coder, quarantineRefererURL);
  ENCODE(coder, quarantineTimestamp);
  ENCODE(coder, quarantineAgentBundleID);
}

- (instancetype)initWithCoder:(NSCoder*)decoder {
  self = [super initWithCoder:decoder];
  if (self) {
    DECODE(decoder, fileSHA256, NSString);
    DECODE(decoder, filePath, NSString);

    DECODE_SELECTOR(decoder, needsBundleHash, NSNumber, boolValue);
    DECODE(decoder, fileBundleHash, NSString);
    DECODE(decoder, fileBundleHashMilliseconds, NSNumber);
    DECODE(decoder, fileBundleBinaryCount, NSNumber);
    DECODE(decoder, fileBundleName, NSString);
    DECODE(decoder, fileBundlePath, NSString);
    DECODE(decoder, fileBundleExecutableRelPath, NSString);
    DECODE(decoder, fileBundleID, NSString);
    DECODE(decoder, fileBundleVersion, NSString);
    DECODE(decoder, fileBundleVersionString, NSString);
    DECODE(decoder, fileBundleCategory, NSString);

    DECODE_ARRAY(decoder, signingChain, MOLCertificate);
    DECODE(decoder, teamID, NSString);
    DECODE(decoder, signingID, NSString);
    DECODE(decoder, cdhash, NSString);
    DECODE_SELECTOR(decoder, codesigningFlags, NSNumber, unsignedIntValue);
    DECODE_SELECTOR(decoder, signingStatus, NSNumber, integerValue);
    DECODE_DICT(decoder, entitlements);
    DECODE_SELECTOR(decoder, entitlementsFiltered, NSNumber, boolValue);
    DECODE(decoder, secureSigningTime, NSDate);
    DECODE(decoder, signingTime, NSDate);

    DECODE(decoder, executingUser, NSString);
    DECODE_SELECTOR(decoder, decision, NSNumber, unsignedLongLongValue);
    DECODE_SELECTOR(decoder, auditReturn, NSNumber, boolValue);
    DECODE_SELECTOR(decoder, identityUnverified, NSNumber, boolValue);
    DECODE_SELECTOR(decoder, identityVendorMatched, NSNumber, boolValue);
    DECODE_SELECTOR(decoder, holdAndAsk, NSNumber, boolValue);
    DECODE_SELECTOR(decoder, silentAuthorization, NSNumber, boolValue);
    DECODE_SELECTOR(decoder, authorizationMethod, NSNumber, integerValue);
    DECODE_SELECTOR(decoder, seatbeltRequired, NSNumber, boolValue);
    DECODE_SELECTOR(decoder, staticRule, NSNumber, boolValue);
    DECODE_SELECTOR(decoder, ruleId, NSNumber, longLongValue);
    DECODE(decoder, pid, NSNumber);
    DECODE(decoder, ppid, NSNumber);
    DECODE(decoder, parentName, NSString);

    DECODE_ARRAY(decoder, loggedInUsers, NSString);
    DECODE_ARRAY(decoder, currentSessions, NSString);
    DECODE_ARRAY(decoder, annotations, NSString);

    DECODE(decoder, quarantineDataURL, NSString);
    DECODE(decoder, quarantineRefererURL, NSString);
    DECODE(decoder, quarantineTimestamp, NSDate);
    DECODE(decoder, quarantineAgentBundleID, NSString);
  }
  return self;
}

- (BOOL)isEqual:(id)other {
  if (other == self) return YES;
  if (![other isKindOfClass:[SNTStoredExecutionEvent class]]) return NO;
  SNTStoredExecutionEvent* o = other;
  return ([self.fileSHA256 isEqual:o.fileSHA256] && [super isEqual:other]);
}

- (NSUInteger)hash {
  NSUInteger prime = 31;
  NSUInteger result = 1;
  result = [super hash];
  result = prime * result + [self.fileSHA256 hash];
  result = prime * result + [self.occurrenceDate hash];
  return result;
}

- (NSString*)description {
  return [NSString
      stringWithFormat:@"SNTStoredExecutionEvent[%@] with SHA-256: %@", self.idx, self.fileSHA256];
}

- (NSString*)publisherInfo {
  return Publisher(self.signingChain, self.teamID);
}

- (NSArray*)signingChainCertRefs {
  return CertificateChain(self.signingChain);
}

- (NSString*)uniqueID {
  // Audit events dedup separately from ordinary executions of the same binary,
  // so an audit-only match is neither merged into nor suppressed by a normal
  // allow/block event for the same hash. Both still key on the file hash, so a
  // binary audited repeatedly yields at most one pending event per sync cycle
  // (the events table is drained on upload) rather than one per execution --
  // which bounds table growth without needing a separate cap. The key is a pure
  // function of already-stored fields, so it is stable and thread-safe.
  NSString* base = self.fileSHA256;
  if (!base.length) {
    // The file could not be read, so there is no content hash; key on what
    // the kernel reported so the event still stores and dedups. Without this,
    // the event table's validity check drops the event silently.
    base = self.cdhash.length ? [NSString stringWithFormat:@"cdhash:%@", self.cdhash]
                              : [NSString stringWithFormat:@"path:%@", self.filePath];
  }
  // Independent suffixes (an AUDIT match on an unverified read is possible), so each
  // combination dedups separately.
  if (self.auditReturn) {
    base = [base stringByAppendingString:@":audit"];
  }
  if (self.identityUnverified) {
    base = [base stringByAppendingString:@":mismatch"];
  }
  return base;
}

- (BOOL)unactionableEvent {
  // Audit matches and unverified allows are deliberate telemetry, so they skip the storage
  // backoff (-[SNTEventTable addStoredEvents:]) and rely on -uniqueID's per-cycle dedup. That
  // needs a content hash: without one the key is unique per target, so hashless unverified
  // allows stay backoff-eligible to bound event volume.
  BOOL dedupableUnverified = self.identityUnverified && self.fileSHA256.length > 0;
  return !self.auditReturn && !dedupableUnverified && (self.decision & SNTEventStateAllow) != 0;
}

- (BOOL)contentAttributesUnverified {
  return self.identityUnverified && !self.identityVendorMatched;
}

- (NSString*)verifiedBundleName {
  return (self.fileBundleName.length && !self.contentAttributesUnverified) ? self.fileBundleName
                                                                           : nil;
}

- (NSString*)applicationName {
  // filePath comes from the kernel, so it names the file that ran even on an unverified read.
  return self.verifiedBundleName ?: self.filePath.lastPathComponent;
}

@end
