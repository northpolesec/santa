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

#import "MOLAuthenticatingURLSession.h"
#include <Security/SecKey.h>

#include <tuple>

#import <Foundation/Foundation.h>
#include <Security/Security.h>

#import "Source/common/MOLCertificate.h"
#import "Source/common/MOLDERDecoder.h"
#include "Source/common/ScopedCFTypeRef.h"

using ScopedCFError = santa::ScopedCFTypeRef<CFErrorRef>;
using ScopedCFDataRef = santa::ScopedCFTypeRef<CFDataRef>;
using ScopedSecKeyRef = santa::ScopedCFTypeRef<SecKeyRef>;
using ScopedSecTrustRef = santa::ScopedCFTypeRef<SecTrustRef>;

@interface MOLAuthenticatingURLSession ()
@property NSURLSessionConfiguration* sessionConfig;
@property(copy, nonatomic) NSArray* anchors;
@property(readwrite, nonatomic) MOLCertificate* clientCertificate;
@end

@implementation MOLAuthenticatingURLSession

- (instancetype)initWithSessionConfiguration:(NSURLSessionConfiguration*)configuration {
  self = [super init];
  if (self) {
    _sessionConfig = configuration;
  }
  return self;
}

- (instancetype)init {
  NSURLSessionConfiguration* config = [NSURLSessionConfiguration ephemeralSessionConfiguration];
  config.TLSMinimumSupportedProtocolVersion = tls_protocol_version_TLSv12;
  config.HTTPShouldUsePipelining = YES;
  return [self initWithSessionConfiguration:config];
}

#pragma mark Session Fetching

- (NSURLSession*)session {
  return [NSURLSession sessionWithConfiguration:self.sessionConfig delegate:self delegateQueue:nil];
}

#pragma mark User Agent property

- (NSString*)userAgent {
  return self.sessionConfig.HTTPAdditionalHeaders[@"User-Agent"];
}

- (void)setUserAgent:(NSString*)userAgent {
  NSMutableDictionary* addlHeaders = [self.sessionConfig.HTTPAdditionalHeaders mutableCopy];
  if (!addlHeaders) addlHeaders = [NSMutableDictionary dictionary];
  addlHeaders[@"User-Agent"] = userAgent;
  self.sessionConfig.HTTPAdditionalHeaders = addlHeaders;
}

#pragma mark Server Roots

- (void)setServerRootsPemFile:(NSString*)serverRootsPemFile {
  if (!serverRootsPemFile) return [self setServerRootsPemData:nil];
  NSError* error;
  NSData* rootsData = [NSData dataWithContentsOfFile:serverRootsPemFile options:0 error:&error];
  if (!rootsData) {
    return [self log:@"Unable to read server root certificate file %@ with error: %@",
                     serverRootsPemFile, error.localizedDescription];
  }
  [self setServerRootsPemData:rootsData];
}

- (void)setServerRootsPemData:(NSData*)serverRootsPemData {
  if (!serverRootsPemData) {
    self.anchors = nil;
    return;
  }

  [self setServerRootsPemString:[[NSString alloc] initWithData:serverRootsPemData
                                                      encoding:NSASCIIStringEncoding]];
}

- (void)setServerRootsPemString:(NSString*)serverRootsPemString {
  if (!serverRootsPemString) {
    self.anchors = nil;
    return;
  }

  NSArray* certs = [MOLCertificate certificatesFromPEM:serverRootsPemString];
  if (!certs.count) {
    return [self log:@"Unable to read server root certificates from data %@", serverRootsPemString];
  }
  // Make a new array of the SecCertificateRef's from the MOLCertificate's.
  NSMutableArray* certRefs = [[NSMutableArray alloc] initWithCapacity:certs.count];
  for (MOLCertificate* cert in certs) {
    [certRefs addObject:(id)cert.certRef];
  }
  self.anchors = certRefs;
}

#pragma mark NSURLSessionDelegate methods

- (void)URLSession:(NSURLSession*)session
    didReceiveChallenge:(NSURLAuthenticationChallenge*)challenge
      completionHandler:(void (^)(NSURLSessionAuthChallengeDisposition disposition,
                                  NSURLCredential* credential))completionHandler {
  NSURLProtectionSpace* protectionSpace = challenge.protectionSpace;

  if (challenge.previousFailureCount > 0) {
    completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
    return;
  }

  if (self.serverHostname && ![self.serverHostname isEqual:protectionSpace.host]) {
    completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
    return;
  }

  if (![protectionSpace.protocol isEqual:NSURLProtectionSpaceHTTPS]) {
    [self log:@"%@ is not a secure protocol", protectionSpace.protocol];
    completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
    return;
  }

  if (!protectionSpace.receivesCredentialSecurely) {
    [self log:@"Secure authentication or protocol cannot be established."];
    completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
    return;
  }

  NSString* authMethod = [protectionSpace authenticationMethod];

  if (authMethod == NSURLAuthenticationMethodClientCertificate) {
    NSURLCredential* cred = [self clientCredentialForProtectionSpace:protectionSpace];
    if (cred) {
      completionHandler(NSURLSessionAuthChallengeUseCredential, cred);
      return;
    } else {
      [self log:@"[Client Trust] Server asked for authentication but no usable certificate found."];
      completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
      return;
    }
  } else if (authMethod == NSURLAuthenticationMethodServerTrust) {
    NSURLCredential* cred = [self serverCredentialForProtectionSpace:protectionSpace];
    if (cred) {
      completionHandler(NSURLSessionAuthChallengeUseCredential, cred);
      return;
    } else {
      [self log:@"[Server Trust] Unable to verify server identity."];
      completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
      return;
    }
  }

  completionHandler(NSURLSessionAuthChallengePerformDefaultHandling, nil);
}

- (void)URLSession:(NSURLSession*)session
                          task:(NSURLSessionTask*)task
    willPerformHTTPRedirection:(NSHTTPURLResponse*)response
                    newRequest:(NSURLRequest*)request
             completionHandler:(void (^)(NSURLRequest*))completionHandler {
  if (self.redirectHandlerBlock) {
    completionHandler(self.redirectHandlerBlock(task, response, request));
  } else if (self.refusesRedirects) {
    completionHandler(NULL);
  } else {
    completionHandler(request);
  }
}

- (void)URLSession:(NSURLSession*)session
                    task:(NSURLSessionTask*)task
    didCompleteWithError:(NSError*)error {
  if (self.taskDidCompleteWithErrorBlock) {
    self.taskDidCompleteWithErrorBlock(session, task, error);
  }
}

#pragma mark NSURLSessionDataDelegate methods

- (void)URLSession:(NSURLSession*)session
          dataTask:(NSURLSessionDataTask*)dataTask
    didReceiveData:(NSData*)data {
  if (self.dataTaskDidReceiveDataBlock) {
    self.dataTaskDidReceiveDataBlock(session, dataTask, data);
  }
}

#pragma mark Private Helpers for URLSession:didReceiveChallenge:completionHandler:

///
///  Handles the process of locating a valid client certificate for authentication.
///  Operates in one of four modes, depending on the configuration in config.plist
///
///  Mode 1: if syncClientAuthCertificateFile is set, use the identity in the pkcs file
///  Mode 2: if syncClientAuthCertificateCn is set, look for an identity in the keychain with a
///          matching common name and return it.
///  Mode 3: if syncClientAuthCertificateIssuer is set, look for an identity in the keychain with a
///          matching issuer common name and return it.
///  Mode 4: use the list of issuer details sent down by the server to find an identity in the
///          keychain.
///
///  If a valid identity cannot be found, returns nil.
///
- (NSURLCredential*)clientCredentialForProtectionSpace:(NSURLProtectionSpace*)protectionSpace {
  __block SecIdentityRef foundIdentity = NULL;

  NSArray* allCerts;
  if (self.clientCertFile) {
    [self log:@"[Client Trust] Using certificate from file: %@", self.clientCertFile];
    foundIdentity = [self identityFromFile:self.clientCertFile password:self.clientCertPassword];
  } else {
    CFArrayRef cfResults = NULL;
    SecItemCopyMatching((__bridge CFDictionaryRef) @{
      (id)kSecClass : (id)kSecClassCertificate,
      (id)kSecReturnRef : @YES,
      (id)kSecMatchLimit : (id)kSecMatchLimitAll
    },
                        (CFTypeRef*)&cfResults);
    NSArray* results = CFBridgingRelease(cfResults);

    allCerts = [MOLCertificate certificatesFromArray:results];

    if (self.clientCertCommonName) {
      [self log:@"[Client Trust] Looking for certificate with common name: %@",
                self.clientCertCommonName];
      foundIdentity = [self identityByFilteringArray:allCerts
                                          commonName:self.clientCertCommonName
                                    issuerCommonName:nil
                                   issuerCountryName:nil
                                       issuerOrgName:nil
                                       issuerOrgUnit:nil];
    } else if (self.clientCertIssuerCn) {
      [self log:@"[Client Trust] Looking for certificate with issuer common name: %@",
                self.clientCertIssuerCn];
      foundIdentity = [self identityByFilteringArray:allCerts
                                          commonName:nil
                                    issuerCommonName:self.clientCertIssuerCn
                                   issuerCountryName:nil
                                       issuerOrgName:nil
                                       issuerOrgUnit:nil];
    } else {
      [self log:@"[Client Trust] Looking for certificate with server-provided CA names"];
      for (NSData* allowedIssuer in protectionSpace.distinguishedNames) {
        MOLDERDecoder* decoder = [[MOLDERDecoder alloc] initWithData:allowedIssuer];

        if (!decoder) {
          continue;
        }

        [self log:@"[Client Trust] Allowed issuer: %@", decoder];

        foundIdentity = [self identityByFilteringArray:allCerts
                                            commonName:nil
                                      issuerCommonName:decoder.commonName
                                     issuerCountryName:decoder.countryName
                                         issuerOrgName:decoder.organizationName
                                         issuerOrgUnit:decoder.organizationalUnit];
        if (foundIdentity) break;
      }
    }
  }

  if (foundIdentity) {
    SecCertificateRef certificate = NULL;
    SecIdentityCopyCertificate(foundIdentity, &certificate);
    MOLCertificate* clientCert = [[MOLCertificate alloc] initWithSecCertificateRef:certificate];
    if (certificate) CFRelease(certificate);
    if (clientCert) [self log:@"[Client Trust] Certificate: %@", clientCert];

    // Record the certificate that is being presented so callers can inspect it (e.g. to check for
    // expiry) after the request completes.
    self.clientCertificate = clientCert;

    // Identities found in the keychain have already had their private key checked while searching
    // for a match, but one loaded from a PKCS#12 file has not. There is no alternative identity to
    // fall back to here, so the result is only logged.
    if (self.clientCertFile) [self identityHasUsableKey:foundIdentity];

    NSArray* intermediates = [self locateIntermediatesForCertificate:clientCert inArray:allCerts];

    NSURLCredential* cred =
        [NSURLCredential credentialWithIdentity:foundIdentity
                                   certificates:(intermediates.count) ? intermediates : nil
                                    persistence:NSURLCredentialPersistenceForSession];
    if (foundIdentity) CFRelease(foundIdentity);
    return cred;
  } else {
    return nil;
  }
}

///
///  Handles the process of evaluating the server's certificate chain.
///  Operates in one of three modes, depending on the configuration in config.plist
///
///  Mode 1: if syncServerAuthRootsData is set, evaluates the server's certificate chain contains
///          one of the certificates in the PEM data in the config plist.
///  Mode 2: if syncServerAuthRootsFile is set, evaluates the server's certificate chain contains
///          one of the certificates in the PEM data in the file specified.
///  Mode 3: evaluates the server's certificate chain is trusted by the keychain.
///
///  If the server's certificate chain does not evaluate for any reason, returns nil.
///
- (NSURLCredential*)serverCredentialForProtectionSpace:(NSURLProtectionSpace*)protectionSpace {
  if (protectionSpace.serverTrust == NULL) {
    [self log:@"[Server Trust] No trust information available"];
    return nil;
  }

  OSStatus err = errSecSuccess;

  if (self.anchors) {
    // Set the anchors to be used during evaluation
    err = SecTrustSetAnchorCertificates(protectionSpace.serverTrust,
                                        (__bridge CFArrayRef)self.anchors);
    if (err != errSecSuccess) {
      [self log:@"[Server Trust] Could not set anchor certificates: %d", err];
      return nil;
    }
  }

  // Print details about the server's leaf certificate.
  NSArray* certChain = CFBridgingRelease(SecTrustCopyCertificateChain(protectionSpace.serverTrust));
  if (certChain.firstObject) {
    MOLCertificate* cert = [[MOLCertificate alloc]
        initWithSecCertificateRef:(__bridge SecCertificateRef)certChain.firstObject];
    [self log:@"[Server Trust] Certificate: %@", cert];
  }

  // Evaluate the server's cert chain.
  CFErrorRef cfErrRef;
  if (!SecTrustEvaluateWithError(protectionSpace.serverTrust, &cfErrRef)) {
    NSError* errRef = CFBridgingRelease(cfErrRef);
    NSError* underlyingError = errRef.userInfo[NSUnderlyingErrorKey];
    NSString* errMsg =
        CFBridgingRelease(SecCopyErrorMessageString((OSStatus)underlyingError.code, NULL));
    [self log:@"[Server Trust] Unable to evaluate certificate chain for server: %@ (%d)", errMsg,
              underlyingError.code];
    return nil;
  }

  // Create and return the credential
  return [NSURLCredential credentialForTrust:protectionSpace.serverTrust];
}

/**
  Given an array of MOLCertificate objects and some properties, filter the array
  repeatedly until an identity is found that fulfills the signing chain.
 */
- (SecIdentityRef)identityByFilteringArray:(NSArray*)array
                                commonName:(NSString*)commonName
                          issuerCommonName:(NSString*)issuerCommonName
                         issuerCountryName:(NSString*)issuerCountryName
                             issuerOrgName:(NSString*)issuerOrgName
                             issuerOrgUnit:(NSString*)issuerOrgUnit {
  NSArray<MOLCertificate*>* sortedCerts = [self filterAndSortArray:array
                                                        commonName:commonName
                                                  issuerCommonName:issuerCommonName
                                                 issuerCountryName:issuerCountryName
                                                     issuerOrgName:issuerOrgName
                                                     issuerOrgUnit:issuerOrgUnit];
  for (MOLCertificate* cert in sortedCerts) {
    SecIdentityRef identityRef = NULL;
    OSStatus status = SecIdentityCreateWithCertificate(NULL, cert.certRef, &identityRef);
    if (status == errSecSuccess) {
      if ([self identityHasUsableKey:identityRef]) return identityRef;

      // The identity exists but its private key can't be used for signing. Another certificate
      // matching the same filters may have a key that can be, so keep looking.
      [self log:@"[Client Trust] Skipping certificate with unusable private key: %@", cert];
      CFRelease(identityRef);
      continue;
    }

    // Avoid infinite recursion from self-signed certs
    if ((!cert.commonName || [cert.commonName isEqual:cert.issuerCommonName]) &&
        (!cert.countryName || [cert.countryName isEqual:cert.issuerCountryName]) &&
        (!cert.orgName || [cert.orgName isEqual:cert.issuerOrgName]) &&
        (!cert.orgUnit || [cert.orgUnit isEqual:cert.issuerOrgUnit])) {
      continue;
    }

    // cert is an intermediate, recurse to find the leaf. If that finds nothing, carry on with the
    // remaining matches rather than abandoning the search.
    SecIdentityRef leafIdentity = [self identityByFilteringArray:array
                                                      commonName:nil
                                                issuerCommonName:cert.commonName
                                               issuerCountryName:cert.countryName
                                                   issuerOrgName:cert.orgName
                                                   issuerOrgUnit:cert.orgUnit];
    if (leafIdentity) return leafIdentity;
  }
  return NULL;
}

/**
  Returns whether the private key of the given identity can actually be used for signing.

  Having an identity doesn't mean the private key is accessible to us, and if it isn't the
  framework will not give us any useful feedback during the handshake. So, pull the private key
  from the identity and attempt to sign some random data with it, replicating what will happen
  during the mTLS handshake.
 */
- (BOOL)identityHasUsableKey:(SecIdentityRef)identity {
  auto [status, scopedPrivateKey] = ScopedSecKeyRef::AssumeFrom(^OSStatus(SecKeyRef* out) {
    return SecIdentityCopyPrivateKey(identity, out);
  });
  if (status != errSecSuccess) {
    return [self privateKeyUsableWithCopyStatus:status signError:nil];
  }

  NSData* dataToSign = [@"test" dataUsingEncoding:NSUTF8StringEncoding];
  auto [scopedDataRef, scopedErrorRef] = ScopedCFError::AssumeFrom([&](CFErrorRef* out) {
    SecKeyAlgorithm algorithm = kSecKeyAlgorithmRSASignatureRaw;
    if (!SecKeyIsAlgorithmSupported(scopedPrivateKey.Unsafe(), kSecKeyOperationTypeSign,
                                    algorithm)) {
      algorithm = kSecKeyAlgorithmECDSASignatureMessageX962SHA256;
    }
    return ScopedCFDataRef::Assume(SecKeyCreateSignature(scopedPrivateKey.Unsafe(), algorithm,
                                                         (__bridge CFDataRef)dataToSign, out));
  });

  return [self privateKeyUsableWithCopyStatus:status
                                    signError:scopedErrorRef.BridgeRelease<NSError*>()];
}

/**
  Classifies the result of the key accessibility check performed by identityHasUsableKey:,
  logging the reason whenever the key is not known to be good.

  Fails open: if the check itself couldn't be performed, the key is treated as usable so that an
  unexpected error doesn't stop us presenting a certificate that would have worked.
 */
- (BOOL)privateKeyUsableWithCopyStatus:(OSStatus)copyStatus signError:(NSError*)signError {
  if (copyStatus != errSecSuccess) {
    [self log:@"[Client Trust] Failed to access private key: %d", copyStatus];
    return NO;
  }

  switch (signError.code) {
    case errSecSuccess: return YES;
    case errSecInteractionNotAllowed:
    case errSecAuthFailed:
      [self log:@"[Client Trust] Private key is inaccessible: %d", (int)signError.code];
      return NO;
    case errSecParam:
      [self log:@"[Client Trust] Neither kSecKeyAlgorithmRSASignatureRaw nor "
                @"kSecKeyAlgorithmECDSASignatureMessageX962SHA256 are supported, unable to "
                @"verify key accessibility"];
      return YES;
    default:
      [self log:@"[Client Trust] Failed to sign data with private key: %d", (int)signError.code];
      return YES;
  }
}

- (NSArray<MOLCertificate*>*)filterAndSortArray:(NSArray<MOLCertificate*>*)array
                                     commonName:(NSString*)commonName
                               issuerCommonName:(NSString*)issuerCommonName
                              issuerCountryName:(NSString*)issuerCountryName
                                  issuerOrgName:(NSString*)issuerOrgName
                                  issuerOrgUnit:(NSString*)issuerOrgUnit {
  NSMutableArray* predicates = [NSMutableArray arrayWithCapacity:5];

  if (commonName) {
    [predicates addObject:[NSPredicate predicateWithFormat:@"SELF.commonName == %@", commonName]];
  }
  if (issuerCommonName) {
    [predicates addObject:[NSPredicate predicateWithFormat:@"SELF.issuerCommonName == %@",
                                                           issuerCommonName]];
  }
  if (issuerCountryName) {
    [predicates addObject:[NSPredicate predicateWithFormat:@"SELF.issuerCountryName == %@",
                                                           issuerCountryName]];
  }
  if (issuerOrgName) {
    [predicates
        addObject:[NSPredicate predicateWithFormat:@"SELF.issuerOrgName == %@", issuerOrgName]];
  }
  if (issuerOrgUnit) {
    [predicates
        addObject:[NSPredicate predicateWithFormat:@"SELF.issuerOrgUnit == %@", issuerOrgUnit]];
  }

  // An AND of no predicates matches every certificate.
  if (!predicates.count) return nil;

  NSCompoundPredicate* andPreds = [NSCompoundPredicate andPredicateWithSubpredicates:predicates];

  NSArray<MOLCertificate*>* filteredCerts = [array filteredArrayUsingPredicate:andPreds];
  if (!filteredCerts.count) return nil;

  return [filteredCerts sortedArrayUsingComparator:^(MOLCertificate* obj1, MOLCertificate* obj2) {
    return [obj2.validFrom compare:obj1.validFrom];
  }];
}

- (SecIdentityRef)identityFromFile:(NSString*)file password:(NSString*)password {
  NSError* error;
  NSData* data = [NSData dataWithContentsOfFile:file options:0 error:&error];
  if (error) {
    [self log:@"[Client Trust] Couldn't open client certificate %@: %@", self.clientCertFile,
              [error localizedDescription]];
    return nil;
  }

  NSDictionary* options = (password ? @{(__bridge id)kSecImportExportPassphrase : password} : @{});
  CFArrayRef cfIdentities;
  OSStatus err =
      SecPKCS12Import((__bridge CFDataRef)data, (__bridge CFDictionaryRef)options, &cfIdentities);
  NSArray* identities = CFBridgingRelease(cfIdentities);

  if (err != errSecSuccess) {
    [self log:@"[Client Trust] Couldn't load client certificate %@: %d", self.clientCertFile, err];
    return nil;
  }

  return (SecIdentityRef)CFBridgingRetain(
      identities.firstObject[(__bridge NSString*)kSecImportItemIdentity]);
}

// For servers that require the intermediate certificate to be presented when
// using a client certificate, this method will attempt to locate those
// intermediates in the keychain. If the intermediate certificate is not in
// the keychain an empty array will be presented instead.
- (NSArray*)locateIntermediatesForCertificate:(MOLCertificate*)leafCert
                                      inArray:(NSArray<MOLCertificate*>*)certs {
  auto [res, scopedTrust] = ScopedSecTrustRef::AssumeFrom(^OSStatus(SecTrustRef* out) {
    return SecTrustCreateWithCertificates(leafCert.certRef, NULL, out);
  });
  if (res != errSecSuccess) {
    NSString* errMsg = CFBridgingRelease(SecCopyErrorMessageString(res, NULL));
    [self log:@"[Client Trust] Failed to create trust for locating intermediate certs: %@", errMsg];
    return nil;
  }

  // Evaluate the trust to create the chain, even though we don't
  // use the result of the evaluation. The certificates seem to be available
  // without calling this but the documentation is clear that
  // SecTrustGetCertificateAtIndex shouldn't be called without calling
  // SecTrustEvaluateWithError first.
  (void)SecTrustEvaluateWithError(scopedTrust.Unsafe(), NULL);

  NSMutableArray* certChain = CFBridgingRelease(SecTrustCopyCertificateChain(scopedTrust.Unsafe()));
  if (certChain.count < 2) return nil;
  return [certChain subarrayWithRange:NSMakeRange(1, certChain.count - 1)];
}

- (void)log:(NSString*)format, ... {
  if (self.loggingBlock) {
    va_list args;
    va_start(args, format);
    NSString* line = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    self.loggingBlock(line);
  }
}

@end
