/// Copyright 2016 Google Inc. All rights reserved.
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

#import "Source/common/SNTBlockMessage.h"

#import "Source/common/SNTConfigurator.h"
#import "Source/common/SNTDeviceEvent.h"
#import "Source/common/SNTLogging.h"
#import "Source/common/SNTStoredExecutionEvent.h"
#import "Source/common/SNTStoredFileAccessEvent.h"
#import "Source/common/SNTStoredNetworkFlowEvent.h"
#import "Source/common/SNTSystemInfo.h"

// Percent-encode a string so it is safe in both URL path and query positions.
// Only RFC 3986 unreserved characters (ALPHA / DIGIT / "-" / "." / "_" / "~")
// are left unencoded, since admin-controlled templates may place values in either.
// A missing value becomes an empty string: a placeholder left in the URL would reach the
// receiver as literal text, or as a stray byte where it starts with hex digits (%cdhash%).
static NSString* EncodedValue(NSString* value) {
  // A whole value of "." or ".." in a path segment is a dot segment, which the browser resolves,
  // so the URL would open a different page. Browsers also resolve "%2E", so encoding can't help.
  if ([value isEqualToString:@"."] || [value isEqualToString:@".."]) return @"";

  static NSCharacterSet* allowed;
  static dispatch_once_t onceToken;
  dispatch_once(&onceToken, ^{
    NSMutableCharacterSet* chars = [NSMutableCharacterSet new];
    [chars addCharactersInRange:NSMakeRange('A', 26)];
    [chars addCharactersInRange:NSMakeRange('a', 26)];
    [chars addCharactersInRange:NSMakeRange('0', 10)];
    [chars addCharactersInString:@"-._~"];
    allowed = [chars copy];
  });
  return [value stringByAddingPercentEncodingWithAllowedCharacters:allowed] ?: @"";
}

@implementation SNTBlockMessage

+ (NSAttributedString*)formatMessage:(NSString*)message withFallback:(NSString*)fallback {
  if (!message.length) {
    message = fallback;
  }

  NSString* htmlHeader = @"<html><head><style>"
                         @"body {"
                         @"  font-family: 'Lucida Grande', 'Helvetica', sans-serif;"
                         @"  font-size: 13px;"
                         @"  text-align: center;"
                         @"}"
                         @"</style></head><body>";
  NSString* htmlFooter = @"</body></html>";
  NSString* fullHTML = [NSString stringWithFormat:@"%@%@%@", htmlHeader, message, htmlFooter];

#ifdef SANTAGUI
  // NSHTMLTextDocumentType is the WebKit-backed importer: ~2.3s on first use in a process and
  // 10-140ms on every use after, always on the main thread. Every message window asks for its
  // block message from inside a SwiftUI `body`, which is re-evaluated on each state change --
  // bundle-hash progress alone ticks many times a second -- so parsing per render pins the main
  // thread and beachballs the whole GUI, menu bar item included.
  //
  // Cache on the exact HTML instead. The message is a pure function of the event and config, so
  // a re-render is always a hit and only a genuinely new message pays for a parse.
  // NSCache is already thread-safe, so there is no lock of our own.
  static NSCache<NSString*, NSAttributedString*>* cache;
  static dispatch_once_t onceToken;
  dispatch_once(&onceToken, ^{
    cache = [[NSCache alloc] init];
    cache.countLimit = 32;
  });

  NSAttributedString* cached = [cache objectForKey:fullHTML];
  if (cached) return cached;

  NSData* htmlData = [fullHTML dataUsingEncoding:NSUTF8StringEncoding];
  NSDictionary* options = @{
    NSDocumentTypeDocumentAttribute : NSHTMLTextDocumentType,
    NSCharacterEncodingDocumentAttribute : @(NSUTF8StringEncoding),
  };
  NSAttributedString* formatted = [[NSAttributedString alloc] initWithHTML:htmlData
                                                                   options:options
                                                        documentAttributes:NULL];
  if (formatted) [cache setObject:formatted forKey:fullHTML];
  return formatted;
#else
  NSString* strippedHTML = [self stringFromHTML:fullHTML];
  if (!strippedHTML) {
    fallback = [fallback stringByReplacingOccurrencesOfString:@"<br />" withString:@"\n"];
    return [[NSAttributedString alloc] initWithString:fallback];
  }
  return [[NSAttributedString alloc] initWithString:strippedHTML];
#endif
}

+ (NSAttributedString*)attributedBlockMessageForEvent:(SNTStoredExecutionEvent*)event
                                        customMessage:(NSString*)customMessage {
  NSString* defaultBlockedMessage = NSLocalizedString(
      @"The following application has been blocked from executing<br />because its trustworthiness "
      @"cannot be determined",
      @"The default message to show the user when an unknown application is blocked");
  NSString* defaultBannedMessage = NSLocalizedString(
      @"The following application has been blocked from<br />executing because it has "
      @"been deemed malicious or against policy",
      @"The default message to show the user when a banned application is blocked");
  NSString* defaultStandaloneMessage = NSLocalizedString(
      @"The following application requires authorization before it can be used",
      @"The default message to show the user when a program requires TouchID/password");

  NSString* message;
  NSString* fallback;
  if (customMessage.length) {
    message = customMessage;
    fallback =
        event.decision == SNTEventStateBlockUnknown ? defaultBlockedMessage : defaultBannedMessage;
  } else if (event.holdAndAsk) {
    message = customMessage;
    fallback = defaultStandaloneMessage;
  } else if (event.decision == SNTEventStateBlockUnknown) {
    message = [[SNTConfigurator configurator] unknownBlockMessage];
    fallback = defaultBlockedMessage;
  } else {
    message = [[SNTConfigurator configurator] bannedBlockMessage];
    fallback = defaultBannedMessage;
  }

  // Said in the message so consent and allowlist requests are made knowing the identity is
  // uncertain. Vendor-unmatched shape only: a vendor-matched read keeps the normal message.
  if (event.contentAttributesUnverified) {
    NSString* banner = NSLocalizedString(
        @"<br /><br />This application's identity could not be verified",
        @"Appended to the block/Standalone message when Santa could not confirm the executed "
        @"file's identity against what the kernel loaded");
    if (message.length) message = [message stringByAppendingString:banner];
    fallback = [fallback stringByAppendingString:banner];
  }

  return [self formatMessage:message withFallback:fallback];
}

+ (NSAttributedString*)attributedBlockMessageForFileAccessEvent:(SNTStoredFileAccessEvent*)event
                                                  customMessage:(NSString*)customMessage {
  NSString* defaultBlockedMesage =
      NSLocalizedString(@"Access to a file has been denied",
                        @"The default message to show the user when access to a file is blocked");

  return [SNTBlockMessage
      formatMessage:customMessage ?: [[SNTConfigurator configurator] fileAccessBlockMessage]
       withFallback:defaultBlockedMesage];
}

+ (NSAttributedString*)attributedBlockMessageForDeviceEvent:(SNTDeviceEvent*)event
                                              bannedMessage:(NSString*)bannedMessage
                                             remountMessage:(NSString*)remountMessage {
  NSString* defaultRemountMessage =
      NSLocalizedString(@"The following device has been remounted with reduced permissions",
                        @"The default message to show the user when a Removable Media "
                        @"(e.g. USB device) is remounted with "
                        @"reduced permissions");
  NSString* defaultBannedMessage =
      NSLocalizedString(@"The following device has been blocked from mounting",
                        @"The default message to show the user when a Removable Media "
                        @"(e.g. USB device) is blocked from mounting");

  // Use the actual event.remountArgs rather than global config,
  // since we have distinct RemovableMediaRemountFlags and EncryptedRemovableMediaRemountFlags
  if (event.remountArgs.count > 0) {
    return [SNTBlockMessage formatMessage:remountMessage withFallback:defaultRemountMessage];
  }
  return [SNTBlockMessage formatMessage:bannedMessage withFallback:defaultBannedMessage];
}

+ (NSAttributedString*)attributedBlockMessageForNetworkMountEventWithCustomMessage:
    (NSString*)customMsg {
  NSString* defaultBannedMessage =
      NSLocalizedString(@"The following network share has been blocked from mounting",
                        @"The default message to show the user when a network mount is blocked");

  return [SNTBlockMessage formatMessage:customMsg withFallback:defaultBannedMessage];
}

+ (NSAttributedString*)attributedBlockMessageForNetworkFlowEvent:(SNTStoredNetworkFlowEvent*)event
                                                   customMessage:(NSString*)customMessage {
  NSString* defaultBlockedMessage = NSLocalizedString(
      @"The following application has been blocked<br />from reaching a network destination",
      @"The default message to show the user when a network flow is blocked");
  NSString* defaultDNSBlockedMessage = NSLocalizedString(
      @"The following application has been blocked<br />from resolving a network name",
      @"The default message to show the user when a DNS lookup is blocked");

  return [SNTBlockMessage
      formatMessage:customMessage
       withFallback:event.dnsQuestion ? defaultDNSBlockedMessage : defaultBlockedMessage];
}

+ (NSString*)blockReasonForEvent:(SNTStoredExecutionEvent*)event {
  NSString* reason;
  switch (event.decision) {
    case SNTEventStateBlockBinary:
      reason = NSLocalizedString(@"Binary rule", @"Block reason for binary rule match");
      break;
    case SNTEventStateBlockCertificate:
      reason = NSLocalizedString(@"Certificate rule", @"Block reason for certificate rule match");
      break;
    case SNTEventStateBlockTeamID:
      reason = NSLocalizedString(@"Team ID rule", @"Block reason for Team ID rule match");
      break;
    case SNTEventStateBlockSigningID:
      reason = NSLocalizedString(@"Signing ID rule", @"Block reason for Signing ID rule match");
      break;
    case SNTEventStateBlockCDHash:
      reason = NSLocalizedString(@"CDHash rule", @"Block reason for CDHash rule match");
      break;
    case SNTEventStateBlockScope:
      reason =
          NSLocalizedString(@"Blocked path regex", @"Block reason for blocked path regex match");
      break;
    case SNTEventStateBlockCELFallback:
      reason = NSLocalizedString(@"CEL fallback rule", @"Block reason for CEL fallback rule match");
      break;
    case SNTEventStateBlockLongPath:
      reason = NSLocalizedString(@"Path too long",
                                 @"Block reason when file path exceeds maximum length");
      break;
    case SNTEventStateBlockUnknown:
      reason = NSLocalizedString(@"No matching rule",
                                 @"Block reason when no rule matched in lockdown mode");
      break;
    case SNTEventStateBlockBinaryMismatch:
      reason = NSLocalizedString(@"Executable could not be verified",
                                 @"Block reason when Santa could not confirm the executable that "
                                 @"ran: the file changed during launch, or could not be read");
      break;
    default:
      reason = NSLocalizedString(@"Unknown", @"Block reason when decision state is unrecognized");
      break;
  }

  if (event.seatbeltRequired) {
    reason = [reason
        stringByAppendingString:NSLocalizedString(
                                    @" (requires running under santactl sandbox)",
                                    @"Block reason suffix for rules that require a seatbelt "
                                    @"sandbox ancestor")];
  }

  return reason;
}

+ (NSString*)stringFromHTML:(NSString*)html {
  NSError* error;
  NSXMLNodeOptions options = NSXMLDocumentIncludeContentTypeDeclaration |
                             NSXMLNodeCompactEmptyElement | NSXMLNodeLoadExternalEntitiesNever |
                             NSXMLNodeNeverEscapeContents;
  NSXMLDocument* xml = [[NSXMLDocument alloc] initWithXMLString:html options:options error:&error];

  if (error) {
    if (error.code != NSXMLParserEmptyDocumentError) {
      LOGW(@"Failed to parse HTML message: %@", error);
      return nil;
    }

    // If the error is that the document is empty, wrap the message in a basic HTML structure and
    // try again.
    html = [NSString stringWithFormat:@"<html><body>%@</body></html>", html];
    xml = [[NSXMLDocument alloc] initWithXMLString:html options:options error:&error];
    if (error) {
      LOGW(@"Failed to parse HTML message: %@", error);
      return nil;
    }
  }

  // Strip any HTML tags out of the message. Also remove any content inside <style> tags and
  // replace <br> elements with a newline.
  NSString* stripXslt =
      @"<?xml version='1.0' encoding='utf-8'?>"
      @"<xsl:stylesheet version='1.0' xmlns:xsl='http://www.w3.org/1999/XSL/Transform'"
      @"                              xmlns:xhtml='http://www.w3.org/1999/xhtml'>"
      @"<xsl:output method='text'/>"
      @"<xsl:template match='br'><xsl:text>\n</xsl:text></xsl:template>"
      @"<xsl:template match='style'/>"
      @"</xsl:stylesheet>";
  NSData* data = [xml objectByApplyingXSLTString:stripXslt arguments:NULL error:&error];
  if (error || ![data isKindOfClass:[NSData class]]) {
    LOGW(@"Failed to strip HTML message: %@", error);
    return nil;
  }
  return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
}

+ (NSString*)replaceFormatString:(NSString*)str
                        withDict:(NSDictionary<NSString*, NSString*>*)replacements {
  __block NSString* formatStr = str;

  [replacements enumerateKeysAndObjectsUsingBlock:^(NSString* key, NSString* value, BOOL* stop) {
    formatStr = [formatStr stringByReplacingOccurrencesOfString:key withString:value];
  }];

  return formatStr;
}

//
//   The following "format strings" will be replaced in the URL provided by
//   `+eventDetailURLForEvent:customURL:templateMapping:`.
//
//   %file_identifier%           - The SHA-256 of the binary being executed.
//   %bundle_or_file_identifier% - The hash of the bundle containing this file or the file itself,
//                                 if no bundle hash is present.
//   %file_bundle_id%            - The bundle id of the binary, if any.
//   %application_name%          - The name the block dialog shows: the bundle name, or the
//                                 file name when there is none or contentAttributesUnverified
//                                 is set.
//   %team_id%                   - The Team ID if present in the signature information.
//   %signing_id%                - The Signing ID if present in the signature information.
//   %cdhash%                    - If signed, the CDHash.
//   %username%                  - The executing user's name.
//   %machine_id%                - The configured machine ID for this host.
//   %hostname%                  - The machine's FQDN.
//   %uuid%                      - The machine's UUID.
//   %serial%                    - The machine's serial number.
//   %file_sha%                  - Deprecated. Acts like %bundle_or_file_identifier%.
//
+ (NSDictionary*)eventDetailTemplateMappingForEvent:(SNTStoredExecutionEvent*)event {
  SNTConfigurator* config = [SNTConfigurator configurator];
  return @{
    @"%file_sha%" : EncodedValue(event.fileSHA256 ? event.fileBundleHash ?: event.fileSHA256 : nil),
    @"%file_identifier%" : EncodedValue(event.fileSHA256),
    @"%bundle_or_file_identifier%" :
        EncodedValue(event.fileSHA256 ? event.fileBundleHash ?: event.fileSHA256 : nil),
    @"%username%" : EncodedValue(event.executingUser),
    @"%file_bundle_id%" : EncodedValue(event.fileBundleID),
    @"%application_name%" : EncodedValue(event.applicationName),
    @"%team_id%" : EncodedValue(event.teamID),
    @"%signing_id%" : EncodedValue(event.signingID),
    @"%cdhash%" : EncodedValue(event.cdhash),
    @"%machine_id%" : EncodedValue(config.machineID),
    @"%hostname%" : EncodedValue([SNTSystemInfo longHostname]),
    @"%uuid%" : EncodedValue([SNTSystemInfo hardwareUUID]),
    @"%serial%" : EncodedValue([SNTSystemInfo serialNumber]),
  };
}

//
//   The following "format strings" will be replaced in the URL provided by
//   `+eventDetailURLForEvent:customURL:templateMapping:`.
//
//   %rule_version%    - The version of the rule that was violated.
//   %rule_name%       - The name of the rule that was violated.
//   %accessed_path%   - The path accessed by the binary.
//   %file_identifier% - The SHA-256 of the binary that performed the access operation.
//   %username%        - The executing user's name.
//   %team_id%         - The Team ID if present in the signature information.
//   %signing_id%      - The Signing ID if present in the signature information.
//   %cdhash%          - If signed, the CDHash.
//   %machine_id%      - The configured machine ID for this host.
//   %hostname%        - The machine's FQDN.
//   %uuid%            - The machine's UUID.
//   %serial%          - The machine's serial number.
//
+ (NSDictionary*)fileAccessEventDetailTemplateMappingForEvent:(SNTStoredFileAccessEvent*)event {
  return @{
    @"%rule_version%" : EncodedValue(event.ruleVersion),
    @"%rule_name%" : EncodedValue(event.ruleName),
    @"%accessed_path%" : EncodedValue(event.accessedPath),
    @"%file_identifier%" : EncodedValue(event.process.fileSHA256),
    @"%username%" : EncodedValue(event.process.executingUser),
    @"%team_id%" : EncodedValue(event.process.teamID),
    @"%signing_id%" : EncodedValue(event.process.signingID),
    @"%cdhash%" : EncodedValue(event.process.cdhash),
    @"%machine_id%" : EncodedValue([[SNTConfigurator configurator] machineID]),
    @"%hostname%" : EncodedValue([SNTSystemInfo longHostname]),
    @"%uuid%" : EncodedValue([SNTSystemInfo hardwareUUID]),
    @"%serial%" : EncodedValue([SNTSystemInfo serialNumber]),
  };
}

// Returns either the generated URL for the passed in event, or an NSURL from the passed in custom
// URL string. If the custom URL string is the string "null", nil will be returned. If no custom
// URL is passed and there is no configured EventDetailURL template, nil will be returned.
// The "format strings" in `templateMapping` will be replaced in the URL, if they are present.
+ (NSURL*)eventDetailURLForEvent:(SNTStoredEvent*)event
                       customURL:(NSString*)url
                 templateMapping:(NSDictionary*)templateMapping {
  NSString* formatStr = url;
  if (!formatStr.length) {
    return nil;
  }

  if ([formatStr isEqualToString:@"null"]) {
    return nil;
  }

  formatStr = [SNTBlockMessage replaceFormatString:formatStr withDict:templateMapping];
  NSURL* u = [NSURL URLWithString:formatStr];
  if (!u) {
    LOGW(@"Unable to generate event detail URL for string '%@'", formatStr);
  }

  return u;
}

+ (NSURL*)eventDetailURLForEvent:(SNTStoredExecutionEvent*)event customURL:(NSString*)url {
  // A vendor-unmatched read's content-derived values may describe a different file than the one
  // that ran, so a URL built from them is withheld rather than filled in.
  if (event.contentAttributesUnverified) {
    for (NSString* token in @[
           @"%file_sha%", @"%file_identifier%", @"%bundle_or_file_identifier%", @"%file_bundle_id%"
         ]) {
      if ([url containsString:token]) return nil;
    }
  }
  return [self eventDetailURLForEvent:event
                            customURL:url
                      templateMapping:[self eventDetailTemplateMappingForEvent:event]];
}

+ (NSURL*)eventDetailURLForFileAccessEvent:(SNTStoredFileAccessEvent*)event
                                 customURL:(NSString*)url {
  return
      [self eventDetailURLForEvent:event
                         customURL:url ?: [[SNTConfigurator configurator] fileAccessEventDetailURL]
                   templateMapping:[self fileAccessEventDetailTemplateMappingForEvent:event]];
}

//
//   Format strings replaced in the URL provided by
//   `+eventDetailURLForNetworkFlowEvent:customURL:`.
//
//   %rule_name%       - Name of the rule that blocked the flow.
//   %remote_hostname% - Destination hostname, if resolved.
//   %remote_address%  - Remote IP address of the flow.
//   %remote_port%     - Remote port of the flow.
//   %file_identifier% - SHA-256 of the process that opened the flow.
//   %team_id%         - Team ID from the signature, if present.
//   %signing_id%      - Signing ID from the signature, if present.
//   %cdhash%          - CDHash, if signed.
//   %username%        - Executing user's name.
//   %machine_id%      - Configured machine ID for this host.
//   %hostname%        - This host's (machine) hostname.
//   %uuid%            - Machine UUID.
//   %serial%          - Machine serial number.
//
+ (NSDictionary*)networkFlowEventDetailTemplateMappingForEvent:(SNTStoredNetworkFlowEvent*)event {
  return @{
    @"%rule_name%" : EncodedValue(event.ruleName),
    @"%remote_hostname%" : EncodedValue(event.hostname),
    @"%remote_address%" : EncodedValue(event.remoteAddress),
    @"%remote_port%" : EncodedValue(@(event.remotePort).stringValue),
    @"%file_identifier%" : EncodedValue(event.process.fileSHA256),
    @"%team_id%" : EncodedValue(event.process.teamID),
    @"%signing_id%" : EncodedValue(event.process.signingID),
    @"%cdhash%" : EncodedValue(event.process.cdhash),
    @"%username%" : EncodedValue(event.process.executingUser),
    @"%machine_id%" : EncodedValue([[SNTConfigurator configurator] machineID]),
    @"%hostname%" : EncodedValue([SNTSystemInfo longHostname]),
    @"%uuid%" : EncodedValue([SNTSystemInfo hardwareUUID]),
    @"%serial%" : EncodedValue([SNTSystemInfo serialNumber]),
  };
}

+ (NSURL*)eventDetailURLForNetworkFlowEvent:(SNTStoredNetworkFlowEvent*)event
                                  customURL:(NSString*)url {
  return [self eventDetailURLForEvent:event
                            customURL:url
                      templateMapping:[self networkFlowEventDetailTemplateMappingForEvent:event]];
}

@end
