/// Copyright 2015 Google Inc. All rights reserved.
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

#import "Source/santactl/Commands/SNTCommandVersion.h"

#import "Source/common/MOLCodesignChecker.h"
#import "Source/common/MOLXPCConnection.h"
#import "Source/common/SNTCommonEnums.h"
#import "Source/common/SNTConfigurator.h"
#import "Source/common/SNTFileInfo.h"
#import "Source/common/SNTLiteDetector.h"
#import "Source/common/SNTXPCUnprivilegedControlInterface.h"

@implementation SNTCommandVersion

REGISTER_COMMAND_NAME(@"version")

+ (BOOL)requiresRoot {
  return NO;
}

+ (BOOL)requiresDaemonConn {
  return NO;
}

+ (NSString*)shortHelpText {
  return @"Show Santa component versions.";
}

+ (NSString*)longHelpText {
  return (@"Show versions of all Santa components and who signed Santa.\n"
          @"  Options:\n"
          @"    --json: Output in JSON format.");
}

- (void)runWithArguments:(NSArray*)arguments {
  if ([arguments containsObject:@"--json"]) {
    [self printJSON];
  } else {
    for (NSString* line in [self versionTableLines]) {
      printf("%s\n", line.UTF8String);
    }
  }
  exit(0);
}

- (void)printJSON {
  NSArray<NSString*>* netdVersions = [self netdVersions];
  NSMutableDictionary* versions = [@{
    @"santad" : [self santadVersion],
    @"santactl" : [self santactlVersion],
    @"SantaGUI" : [self santaAppVersion],
    @"signed_by" : [self santadSigner],
  } mutableCopy];

  if (santa::SNTIsLiteInstall()) {
    versions[@"edition"] = @"Lite";
  }
  if (netdVersions.count > 0) {
    versions[@"santanetd"] = netdVersions[0];
  }
  if (netdVersions.count > 1) {
    versions[@"santanetd_bundled"] = netdVersions[1];
  }

  NSData* versionsData = [NSJSONSerialization dataWithJSONObject:versions
                                                         options:NSJSONWritingPrettyPrinted
                                                           error:nil];
  NSString* versionsStr = [[NSString alloc] initWithData:versionsData
                                                encoding:NSUTF8StringEncoding];
  printf("%s\n", [versionsStr UTF8String]);
}

- (NSArray<NSString*>*)versionTableLines {
  NSMutableArray<NSString*>* lines = [NSMutableArray array];
  void (^row)(NSString*, NSString*) = ^(NSString* label, NSString* value) {
    [lines addObject:[NSString stringWithFormat:@"%-20s | %@", label.UTF8String, value]];
  };

  if (santa::SNTIsLiteInstall()) {
    row(@"Edition", @"Lite");
  }
  row(@"santad", [self santadVersion]);
  row(@"santactl", [self santactlVersion]);
  row(@"SantaGUI", [self santaAppVersion]);

  NSArray<NSString*>* netdVersions = [self netdVersions];
  if (netdVersions.count > 1) {
    row(@"santanetd (BETA)",
        [NSString stringWithFormat:@"%@ (bundled: %@)", netdVersions[0], netdVersions[1]]);
  } else if (netdVersions.count > 0) {
    row(@"santanetd (BETA)", netdVersions[0]);
  }

  row(@"Signed by", [self santadSigner]);

  return lines;
}

// The santanetd versions to show: none if santanetd isn't in use, otherwise the loaded version (or
// the bundled one if it isn't loaded), followed by the bundled version if it differs.
- (NSArray<NSString*>*)netdVersions {
  // Best-effort connection to santad for querying santanetd info.
  // Skip XPC queries if the connection fails to avoid unnecessary timeouts.
  NSDictionary* loadedNetdInfo = nil;
  BOOL netExtEnabled = NO;
  [self.daemonConn resume];
  if (self.daemonConn.isConnected) {
    loadedNetdInfo = [self queryLoadedNetdBundleInfo];
    netExtEnabled = [self queryNetworkExtensionEnabled];
  }
  NSString* loaded = [self composeVersionsFromDict:loadedNetdInfo];
  NSString* bundled = [[NSFileManager defaultManager] fileExistsAtPath:@(kSantaNetdPath)]
                          ? [self santanetdBundledVersion]
                          : @"";

  if (loaded.length > 0) {
    return (bundled.length > 0 && ![loaded isEqualToString:bundled]) ? @[ loaded, bundled ]
                                                                     : @[ loaded ];
  }
  return (bundled.length > 0 && netExtEnabled) ? @[ bundled ] : @[];
}

// Every component ships in the same signed bundle, so santad's signer stands for the install.
- (NSString*)santadSigner {
  return [[MOLCodesignChecker alloc] initWithBinaryPath:@(kSantaDPath)].signerDescription
             ?: @"unknown";
}

- (NSDictionary*)queryLoadedNetdBundleInfo {
  dispatch_semaphore_t sema = dispatch_semaphore_create(0);
  self.daemonConn.invalidationHandler = ^{
    dispatch_semaphore_signal(sema);
  };

  __block NSDictionary* result = nil;
  [[self.daemonConn remoteObjectProxy]
      networkExtensionLoadedBundleVersionInfo:^(NSDictionary* bundleInfo) {
        result = bundleInfo;
        dispatch_semaphore_signal(sema);
      }];

  dispatch_semaphore_wait(sema, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
  return result;
}

- (BOOL)queryNetworkExtensionEnabled {
  dispatch_semaphore_t sema = dispatch_semaphore_create(0);
  self.daemonConn.invalidationHandler = ^{
    dispatch_semaphore_signal(sema);
  };

  __block BOOL enabled = NO;
  [[self.daemonConn remoteObjectProxy] networkExtensionEnabled:^(BOOL result) {
    enabled = result;
    dispatch_semaphore_signal(sema);
  }];

  dispatch_semaphore_wait(sema, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC));
  return enabled;
}

- (NSString*)composeVersionWithShortVersion:(NSString*)productVersion
                                fullVersion:(NSString*)fullVersion {
  if (!fullVersion.length) return @"";
  NSString* buildVersion = [[fullVersion componentsSeparatedByString:@"."] lastObject];
  return [NSString stringWithFormat:@"%@ (build %@)", productVersion, buildVersion];
}

// Compose a version string from a plist dictionary whose values are read type-safely. Used for
// dictionaries that don't come from an SNTFileInfo: the netext bundle info returned over XPC and
// santactl's own mainBundle.
- (NSString*)composeVersionsFromDict:(NSDictionary*)dict {
  NSString* (^string)(NSString*) = ^NSString*(NSString* key) {
    id value = dict[key];
    return [value isKindOfClass:[NSString class]] ? value : nil;
  };
  return [self composeVersionWithShortVersion:string(@"CFBundleShortVersionString")
                                  fullVersion:string(@"CFBundleVersion")];
}

- (NSString*)composeVersionsFromFileInfo:(SNTFileInfo*)fileInfo {
  return [self composeVersionWithShortVersion:[fileInfo bundleShortVersionString]
                                  fullVersion:[fileInfo bundleVersion]];
}

- (NSString*)santadVersion {
  return [self composeVersionsFromFileInfo:[[SNTFileInfo alloc] initWithPath:@(kSantaDPath)]];
}

- (NSString*)santaAppVersion {
  return [self composeVersionsFromFileInfo:[[SNTFileInfo alloc] initWithPath:@(kSantaAppPath)]];
}

- (NSString*)santactlVersion {
  return [self composeVersionsFromDict:[[NSBundle mainBundle] infoDictionary]];
}

- (NSString*)santanetdBundledVersion {
  return [self composeVersionsFromFileInfo:[[SNTFileInfo alloc] initWithPath:@(kSantaNetdPath)]];
}

@end
