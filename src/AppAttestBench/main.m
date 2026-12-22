// AppAttestBench: Deep Apple App Attest, DeviceCheck, Secure Enclave (ECDSA + ECDH) & LocalAuthentication Inspector
#import <UIKit/UIKit.h>
#import <CommonCrypto/CommonDigest.h>
#import <DeviceCheck/DeviceCheck.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

static NSString *hexData(NSData *d, NSUInteger maxBytes) {
  if (!d.length) return @"(nil)";
  const uint8_t *b = d.bytes;
  NSUInteger n = MIN(d.length, maxBytes);
  NSMutableString *s = [NSMutableString stringWithCapacity:n * 2 + 4];
  for (NSUInteger i = 0; i < n; ++i) [s appendFormat:@"%02x", b[i]];
  if (d.length > maxBytes) [s appendString:@"..."];
  return s;
}

static NSDictionary *mkRow(NSString *group, NSString *name, NSString *status, NSString *detail) {
  return @{@"group": group, @"name": name, @"status": status, @"detail": detail};
}

static void runAppAttestSuite(void (^completion)(NSDictionary *report)) {
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    NSMutableArray<NSDictionary *> *rows = [NSMutableArray array];

    // 1. Secure Enclave P-256 Keygen + ECDSA-SHA256 Sign/Verify + Two-Way ECDH
    NSData *tag = [@"com.mun.appattestbench.sep" dataUsingEncoding:NSUTF8StringEncoding];
    SecItemDelete((__bridge CFDictionaryRef)@{
      (id)kSecClass: (id)kSecClassKey,
      (id)kSecAttrApplicationTag: tag,
    });
    CFErrorRef err = NULL;
    SecAccessControlRef ac = SecAccessControlCreateWithFlags(
        kCFAllocatorDefault, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        kSecAccessControlPrivateKeyUsage, &err);
    NSDictionary *sepAttrs = @{
      (id)kSecAttrKeyType: (id)kSecAttrKeyTypeECSECPrimeRandom,
      (id)kSecAttrKeySizeInBits: @256,
      (id)kSecAttrTokenID: (id)kSecAttrTokenIDSecureEnclave,
      (id)kSecPrivateKeyAttrs: @{
        (id)kSecAttrIsPermanent: @NO,
        (id)kSecAttrApplicationTag: tag,
        (id)kSecAttrAccessControl: (__bridge id)ac,
      }
    };
    SecKeyRef sepPriv = SecKeyCreateRandomKey((__bridge CFDictionaryRef)sepAttrs, &err);
    if (ac) CFRelease(ac);
    if (sepPriv) {
      SecKeyRef sepPub = SecKeyCopyPublicKey(sepPriv);
      NSData *pubBytes = sepPub ? (__bridge_transfer NSData *)SecKeyCopyExternalRepresentation(sepPub, &err) : nil;
      [rows addObject:mkRow(@"1. Secure Enclave", @"SEP EC P-256 Keygen", @"PASS",
                            [NSString stringWithFormat:@"pub=%luB (%@)", (unsigned long)pubBytes.length, hexData(pubBytes, 12)])];

      NSData *msg = [@"AppAttestBench-ECDSA-Challenge-2026" dataUsingEncoding:NSUTF8StringEncoding];
      NSData *sig = (__bridge_transfer NSData *)SecKeyCreateSignature(
          sepPriv, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, (__bridge CFDataRef)msg, &err);
      BOOL verified = (sig && sepPub) &&
                      SecKeyVerifySignature(sepPub, kSecKeyAlgorithmECDSASignatureMessageX962SHA256,
                                            (__bridge CFDataRef)msg, (__bridge CFDataRef)sig, &err);
      [rows addObject:mkRow(@"1. Secure Enclave", @"SEP ECDSA-SHA256 Sign/Verify",
                            verified ? @"PASS" : @"FAIL",
                            verified ? [NSString stringWithFormat:@"Verified OK (%luB DER sig)", (unsigned long)sig.length]
                                     : [NSString stringWithFormat:@"Failed: %@", (__bridge NSError *)err])];

      // Two-way ECDH cross-check with ephemeral software P-256 keypair
      NSDictionary *peerAttrs = @{
        (id)kSecAttrKeyType: (id)kSecAttrKeyTypeECSECPrimeRandom,
        (id)kSecAttrKeySizeInBits: @256,
        (id)kSecPrivateKeyAttrs: @{(id)kSecAttrIsPermanent: @NO},
      };
      SecKeyRef peerPriv = SecKeyCreateRandomKey((__bridge CFDictionaryRef)peerAttrs, &err);
      SecKeyRef peerPub = peerPriv ? SecKeyCopyPublicKey(peerPriv) : NULL;
      NSData *s1 = (peerPub) ? (__bridge_transfer NSData *)SecKeyCopyKeyExchangeResult(
          sepPriv, kSecKeyAlgorithmECDHKeyExchangeStandard, peerPub, (__bridge CFDictionaryRef)@{}, &err) : nil;
      NSData *s2 = (peerPriv && sepPub) ? (__bridge_transfer NSData *)SecKeyCopyKeyExchangeResult(
          peerPriv, kSecKeyAlgorithmECDHKeyExchangeStandard, sepPub, (__bridge CFDictionaryRef)@{}, &err) : nil;
      BOOL ecdhOK = (s1.length == 32 && s2.length == 32 && [s1 isEqualToData:s2]);
      [rows addObject:mkRow(@"1. Secure Enclave", @"SEP ECDH Shared Secret",
                            ecdhOK ? @"PASS" : @"FAIL",
                            ecdhOK ? [NSString stringWithFormat:@"32B match (%@)", hexData(s1, 12)]
                                   : [NSString stringWithFormat:@"Mismatch s1=%luB s2=%luB err=%@",
                                      (unsigned long)s1.length, (unsigned long)s2.length, (__bridge NSError *)err])];
      if (peerPub) CFRelease(peerPub);
      if (peerPriv) CFRelease(peerPriv);
      if (sepPub) CFRelease(sepPub);
      CFRelease(sepPriv);
    } else {
      NSError *ne = (__bridge_transfer NSError *)err;
      [rows addObject:mkRow(@"1. Secure Enclave", @"SEP EC P-256 Keygen", @"FAIL",
                            [NSString stringWithFormat:@"Error: %@", ne.localizedDescription])];
    }

    // 2. LocalAuthentication (Biometrics, Passcode, domainState)
    LAContext *laBio = [LAContext new];
    NSError *bioErr = nil;
    BOOL bioOK = [laBio canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&bioErr];
    NSString *bioType = (laBio.biometryType == LABiometryTypeFaceID) ? @"Face ID"
                        : (laBio.biometryType == LABiometryTypeTouchID ? @"Touch ID" : @"None");
    [rows addObject:mkRow(@"2. LocalAuthentication", @"Biometrics Policy",
                          bioOK ? @"PASS" : @"WARN",
                          bioOK ? [NSString stringWithFormat:@"Enrolled (%@)", bioType]
                                : [NSString stringWithFormat:@"%ld (%@)", (long)bioErr.code, bioType])];

    LAContext *laPass = [LAContext new];
    NSError *passErr = nil;
    BOOL passOK = [laPass canEvaluatePolicy:LAPolicyDeviceOwnerAuthentication error:&passErr];
    [rows addObject:mkRow(@"2. LocalAuthentication", @"DeviceOwnerAuthentication (Passcode)",
                          passOK ? @"PASS" : @"WARN",
                          passOK ? @"Available (YES)"
                                 : [NSString stringWithFormat:@"NO (code=%ld)", (long)passErr.code])];

    NSData *modernHash = nil;
    if ([laBio respondsToSelector:NSSelectorFromString(@"domainState")]) {
      id ds = [laBio valueForKey:@"domainState"];
      id bioDs = [ds valueForKey:@"biometry"];
      modernHash = [bioDs valueForKey:@"stateHash"];
    }
    NSData *classicHash = laBio.evaluatedPolicyDomainState;
    [rows addObject:mkRow(@"2. LocalAuthentication", @"Biometry Domain State",
                          (modernHash.length > 0 || classicHash.length > 0) ? @"PASS" : @"INFO",
                          [NSString stringWithFormat:@"domainState.stateHash=%luB (%@) · classic=%luB",
                           (unsigned long)modernHash.length, hexData(modernHash, 10),
                           (unsigned long)classicHash.length])];

    // 3. Apple DeviceCheck (isSupported + generateToken)
    BOOL dcSup = [DCDevice currentDevice].isSupported;
    [rows addObject:mkRow(@"3. Apple DeviceCheck", @"DCDevice.isSupported",
                          dcSup ? @"PASS" : @"FAIL", dcSup ? @"YES" : @"NO")];
    if (dcSup) {
      dispatch_semaphore_t sem = dispatch_semaphore_create(0);
      __block NSData *tok = nil;
      __block NSError *dcErr = nil;
      [[DCDevice currentDevice] generateTokenWithCompletionHandler:^(NSData *t, NSError *e) {
        tok = t;
        dcErr = e;
        dispatch_semaphore_signal(sem);
      }];
      long timedOut = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 6 * NSEC_PER_SEC));
      if (timedOut != 0) {
        [rows addObject:mkRow(@"3. Apple DeviceCheck", @"DCDevice.generateToken", @"INFO",
                              @"Timed out after 6s (requires Apple BAA hardware)")];
      } else if (tok.length > 0) {
        [rows addObject:mkRow(@"3. Apple DeviceCheck", @"DCDevice.generateToken", @"PASS",
                              [NSString stringWithFormat:@"Token received (%luB)", (unsigned long)tok.length])];
      } else {
        [rows addObject:mkRow(@"3. Apple DeviceCheck", @"DCDevice.generateToken", @"INFO",
                              [NSString stringWithFormat:@"Expected on Soft-SEP: %@ (%ld)",
                               dcErr.domain ?: @"DCError", (long)dcErr.code])];
      }
    }

    // 4. Apple App Attest (isSupported + generateKey + attestKey)
    DCAppAttestService *aa = [DCAppAttestService sharedService];
    BOOL aaSup = aa.isSupported;
    [rows addObject:mkRow(@"4. Apple App Attest", @"DCAppAttestService.isSupported",
                          aaSup ? @"PASS" : @"FAIL", aaSup ? @"YES" : @"NO")];
    if (aaSup) {
      dispatch_semaphore_t semKey = dispatch_semaphore_create(0);
      __block NSString *keyId = nil;
      __block NSError *keyErr = nil;
      [aa generateKeyWithCompletionHandler:^(NSString *k, NSError *e) {
        keyId = k;
        keyErr = e;
        dispatch_semaphore_signal(semKey);
      }];
      long tKey = dispatch_semaphore_wait(semKey, dispatch_time(DISPATCH_TIME_NOW, 6 * NSEC_PER_SEC));
      if (tKey != 0) {
        [rows addObject:mkRow(@"4. Apple App Attest", @"generateKey", @"INFO", @"Timed out after 6s")];
      } else if (keyId.length > 0) {
        [rows addObject:mkRow(@"4. Apple App Attest", @"generateKey", @"PASS",
                              [NSString stringWithFormat:@"keyId=%@", keyId])];
        uint8_t ch[CC_SHA256_DIGEST_LENGTH];
        const char *c = "AppAttestBench-Challenge";
        CC_SHA256(c, (CC_LONG)strlen(c), ch);
        NSData *chData = [NSData dataWithBytes:ch length:sizeof(ch)];
        dispatch_semaphore_t semAtt = dispatch_semaphore_create(0);
        __block NSData *attObj = nil;
        __block NSError *attErr = nil;
        [aa attestKey:keyId clientDataHash:chData completionHandler:^(NSData *obj, NSError *e) {
          attObj = obj;
          attErr = e;
          dispatch_semaphore_signal(semAtt);
        }];
        long tAtt = dispatch_semaphore_wait(semAtt, dispatch_time(DISPATCH_TIME_NOW, 6 * NSEC_PER_SEC));
        if (tAtt != 0) {
          [rows addObject:mkRow(@"4. Apple App Attest", @"attestKey (Apple BAA)", @"INFO", @"Timed out after 6s")];
        } else if (attObj.length > 0) {
          [rows addObject:mkRow(@"4. Apple App Attest", @"attestKey (Apple BAA)", @"PASS",
                                [NSString stringWithFormat:@"Attestation object=%luB", (unsigned long)attObj.length])];
        } else {
          [rows addObject:mkRow(@"4. Apple App Attest", @"attestKey (Apple BAA)", @"INFO",
                                [NSString stringWithFormat:@"Expected on Soft-SEP: %@ (%ld)",
                                 attErr.domain ?: @"DCError", (long)attErr.code])];
        }
      } else {
        [rows addObject:mkRow(@"4. Apple App Attest", @"generateKey", @"INFO",
                              [NSString stringWithFormat:@"%@ (%ld): %@",
                               keyErr.domain ?: @"DCError", (long)keyErr.code, keyErr.localizedDescription ?: @""])];
      }
    }

    NSInteger pass = 0, fail = 0, info = 0;
    for (NSDictionary *r in rows) {
      if ([r[@"status"] isEqualToString:@"PASS"]) pass++;
      else if ([r[@"status"] isEqualToString:@"FAIL"]) fail++;
      else info++;
    }
    NSISO8601DateFormatter *iso = [NSISO8601DateFormatter new];
    NSDictionary *rep = @{
      @"app": @"AppAttestBench",
      @"version": @"1.0.0",
      @"timestamp": [iso stringFromDate:[NSDate date]],
      @"summary": @{@"pass": @(pass), @"fail": @(fail), @"info": @(info), @"total": @(rows.count)},
      @"checks": rows
    };
    dispatch_async(dispatch_get_main_queue(), ^{ completion(rep); });
  });
}

@interface AABViewController : UITableViewController
@property(nonatomic, strong) NSDictionary *report;
@end
@implementation AABViewController
- (void)viewDidLoad {
  [super viewDidLoad];
  self.title = @"AppAttestBench";
  self.tableView.backgroundColor = [UIColor systemGroupedBackgroundColor];
  runAppAttestSuite(^(NSDictionary *rep) {
    self.report = rep;
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *outPath = [docs stringByAppendingPathComponent:@"appattest_report.json"];
    NSData *json = [NSJSONSerialization dataWithJSONObject:rep options:NSJSONWritingPrettyPrinted error:nil];
    [json writeToFile:outPath atomically:YES];
    NSDictionary *s = rep[@"summary"];
    UILabel *hdr = [[UILabel alloc] initWithFrame:CGRectMake(0, 0, 320, 76)];
    hdr.numberOfLines = 2;
    hdr.textAlignment = NSTextAlignmentCenter;
    hdr.font = [UIFont boldSystemFontOfSize:19];
    hdr.textColor = [s[@"fail"] integerValue] == 0 ? [UIColor systemGreenColor] : [UIColor systemRedColor];
    hdr.text = [NSString stringWithFormat:@"SEP + App Attest + DeviceCheck\n%@ PASS · %@ INFO · %@ FAIL",
                s[@"pass"], s[@"info"], s[@"fail"]];
    self.tableView.tableHeaderView = hdr;
    [self.tableView reloadData];
  });
}
- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)section {
  return [(NSArray *)self.report[@"checks"] count];
}
- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
  UITableViewCell *cell = [tv dequeueReusableCellWithIdentifier:@"c"] ?: [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"c"];
  NSDictionary *r = self.report[@"checks"][ip.row];
  NSString *st = r[@"status"];
  cell.textLabel.text = [NSString stringWithFormat:@"[%@] %@", st, r[@"name"]];
  cell.textLabel.textColor = [st isEqualToString:@"PASS"] ? [UIColor systemGreenColor]
                             : ([st isEqualToString:@"FAIL"] ? [UIColor systemRedColor] : [UIColor systemOrangeColor]);
  cell.textLabel.font = [UIFont boldSystemFontOfSize:14];
  cell.detailTextLabel.text = r[@"detail"];
  cell.detailTextLabel.numberOfLines = 0;
  cell.detailTextLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
  return cell;
}
@end

@interface AABSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end
@implementation AABSceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)opts {
  UIWindowScene *ws = (UIWindowScene *)scene;
  self.window = [[UIWindow alloc] initWithWindowScene:ws];
  self.window.rootViewController = [[UINavigationController alloc] initWithRootViewController:[AABViewController new]];
  [self.window makeKeyAndVisible];
}
@end

@interface AABAppDelegate : UIResponder <UIApplicationDelegate>
@end
@implementation AABAppDelegate
- (UISceneConfiguration *)application:(UIApplication *)app configurationForConnectingSceneSession:(UISceneSession *)session options:(UISceneConnectionOptions *)opts {
  UISceneConfiguration *cfg = [[UISceneConfiguration alloc] initWithName:@"Default" sessionRole:session.role];
  cfg.delegateClass = [AABSceneDelegate class];
  return cfg;
}
@end

int main(int argc, char *argv[]) {
  @autoreleasepool {
    return UIApplicationMain(argc, argv, nil, NSStringFromClass([AABAppDelegate class]));
  }
}
