// DirectSyscallBench: ARM64 raw svc #0x80 Darwin syscall, memory integrity & DTTJailbreakDetection audit
#import <UIKit/UIKit.h>
#import <CommonCrypto/CommonDigest.h>
#import <arpa/inet.h>
#import <dlfcn.h>
#import <errno.h>
#import <fcntl.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#import <netinet/in.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <sys/sysctl.h>
#import <unistd.h>

// Raw ARM64 Darwin syscall via svc #0x80 (bypasses libc wrappers & userland fishhook/substrate hooks)
static long raw_svc(long num, long a0, long a1, long a2, long a3, long a4, long a5, int *out_err) {
  register long x0 __asm__("x0") = a0;
  register long x1 __asm__("x1") = a1;
  register long x2 __asm__("x2") = a2;
  register long x3 __asm__("x3") = a3;
  register long x4 __asm__("x4") = a4;
  register long x5 __asm__("x5") = a5;
  register long x16 __asm__("x16") = num;
  uint64_t carry = 0;
  __asm__ volatile(
      "svc #0x80\n"
      "cset %[c], cs\n"
      : "+r"(x0), "+r"(x1), [c] "=r"(carry)
      : "r"(x2), "r"(x3), "r"(x4), "r"(x5), "r"(x16)
      : "memory", "cc");
  if (carry) {
    if (out_err) *out_err = (int)x0;
    return -1;
  }
  if (out_err) *out_err = 0;
  return x0;
}

// Darwin ARM64 syscall numbers
enum {
  kSysFork = 2,
  kSysOpen = 5,
  kSysClose = 6,
  kSysGetpid = 20,
  kSysAccess = 33,
  kSysGetppid = 39,
  kSysSocket = 97,
  kSysConnect = 98,
  kSysCsops = 169,
  kSysSysctl = 202,
  kSysStat64 = 338,
  kSysLstat64 = 340,
};

static NSDictionary *mkCheck(NSString *group, NSString *name, NSString *status, NSString *detail) {
  return @{@"group": group, @"name": name, @"status": status, @"detail": detail};
}

static NSString *sha256Hex(const void *data, size_t len) {
  uint8_t digest[CC_SHA256_DIGEST_LENGTH];
  CC_SHA256(data, (CC_LONG)len, digest);
  NSMutableString *hex = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
  for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) [hex appendFormat:@"%02x", digest[i]];
  return hex;
}

static NSDictionary *runDirectSyscallSuite(void) {
  NSMutableArray<NSDictionary *> *checks = [NSMutableArray array];
  int err = 0;

  // 1. Raw svc getpid / getppid
  long pid = raw_svc(kSysGetpid, 0, 0, 0, 0, 0, 0, &err);
  long ppid = raw_svc(kSysGetppid, 0, 0, 0, 0, 0, 0, &err);
  [checks addObject:mkCheck(@"1. Raw SVC Process", @"svc getpid/getppid",
                            (pid > 1 && ppid == 1) ? @"PASS" : @"FAIL",
                            [NSString stringWithFormat:@"pid=%ld ppid=%ld (expected ppid=1)", pid, ppid])];

  // 2. Raw svc fork() must be denied by sandbox
  long fr = raw_svc(kSysFork, 0, 0, 0, 0, 0, 0, &err);
  if (fr == 0) _exit(0);
  [checks addObject:mkCheck(@"1. Raw SVC Process", @"svc fork() sandbox block",
                            (fr < 0 && (err == EPERM || err == EACCES)) ? @"PASS" : @"FAIL",
                            [NSString stringWithFormat:@"ret=%ld errno=%d", fr, err])];

  // 3. Raw svc sysctl KERN_PROC_PID -> P_TRACED check
  int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, (int)pid};
  struct kinfo_proc kp;
  memset(&kp, 0, sizeof(kp));
  size_t klen = sizeof(kp);
  long sr = raw_svc(kSysSysctl, (long)mib, 4, (long)&kp, (long)&klen, 0, 0, &err);
  BOOL traced = (sr == 0) && ((kp.kp_proc.p_flag & P_TRACED) != 0);
  [checks addObject:mkCheck(@"1. Raw SVC Process", @"svc sysctl P_TRACED",
                            (sr == 0 && !traced) ? @"PASS" : @"FAIL",
                            [NSString stringWithFormat:@"ret=%ld p_flag=0x%x traced=%d", sr, kp.kp_proc.p_flag, traced])];

  // 4. Raw svc csops STATUS & VALIDATION_CATEGORY
  uint32_t csFlags = 0;
  int csErr = 0;
  long csRet = raw_svc(kSysCsops, pid, 0 /*CS_OPS_STATUS*/, (long)&csFlags, sizeof(csFlags), 0, 0, &csErr);
  uint32_t csCat = 0;
  int catErr = 0;
  long catRet = raw_svc(kSysCsops, pid, 17 /*CS_OPS_VALIDATION_CATEGORY*/, (long)&csCat, sizeof(csCat), 0, 0, &catErr);
  BOOL csValid = (csFlags & 0x1u) != 0;
  BOOL csDebug = (csFlags & 0x10000000u) != 0;
  BOOL csPlat = (csFlags & 0x04000000u) != 0;
  [checks addObject:mkCheck(@"1. Raw SVC Process", @"svc csops status/category",
                            (csRet == 0 && csValid && !csDebug && !csPlat) ? @"PASS" : @"FAIL",
                            [NSString stringWithFormat:@"flags=0x%08x valid=%d debug=%d platform=%d cat=%u(ret=%ld)",
                                                       csFlags, csValid, csDebug, csPlat, csCat, catRet])];

  // 5. Raw svc stat64 + access across jailbreak, DTTJailbreakDetection & VM artifacts
  const char *badPaths[] = {
    "/Applications/Cydia.app",
    "/Applications/Sileo.app",
    "/Applications/Zebra.app",
    "/Library/MobileSubstrate/MobileSubstrate.dylib",
    "/usr/lib/libhooker.dylib",
    "/usr/lib/TweakInject.dylib",
    "/bin/bash",
    "/bin/sh",
    "/usr/sbin/sshd",
    "/usr/bin/ssh",
    "/etc/apt",
    "/private/var/lib/apt",
    "/private/var/lib/cydia",
    "/private/var/stash",
    "/private/var/jb",
    "/var/jb",
    "/private/var/idroid",
    "/var/idroid",
    "/usr/libexec/idroid-installd",
    "/Library/Audio/Plug-Ins/HAL/iDroidAudio.driver",
    "/dev/idroid-audio",
  };
  NSMutableArray<NSString *> *foundArtifacts = [NSMutableArray array];
  size_t badCount = sizeof(badPaths) / sizeof(badPaths[0]);
  for (size_t i = 0; i < badCount; ++i) {
    struct stat st;
    int e1 = 0, e2 = 0;
    long r1 = raw_svc(kSysStat64, (long)badPaths[i], (long)&st, 0, 0, 0, 0, &e1);
    long r2 = raw_svc(kSysAccess, (long)badPaths[i], F_OK, 0, 0, 0, 0, &e2);
    if (r1 == 0 || r2 == 0) {
      [foundArtifacts addObject:[NSString stringWithUTF8String:badPaths[i]]];
    }
  }
  [checks addObject:mkCheck(@"2. Raw SVC Filesystem", @"svc stat64/access JB+VM paths",
                            foundArtifacts.count == 0 ? @"PASS" : @"FAIL",
                            foundArtifacts.count == 0
                                ? [NSString stringWithFormat:@"0/%zu suspicious paths visible", badCount]
                                : [NSString stringWithFormat:@"Found: %@", [foundArtifacts componentsJoinedByString:@", "]])];

  // 6. DTTJailbreakDetection symlink checks (lstat64 S_ISLNK on standard system dirs)
  const char *symDirs[] = {
    "/Applications", "/Library/Ringtones", "/Library/Wallpaper", "/usr/libexec", "/usr/share"
  };
  NSMutableArray<NSString *> *symHits = [NSMutableArray array];
  for (size_t i = 0; i < sizeof(symDirs) / sizeof(symDirs[0]); ++i) {
    struct stat st;
    int e = 0;
    if (raw_svc(kSysLstat64, (long)symDirs[i], (long)&st, 0, 0, 0, 0, &e) == 0 && S_ISLNK(st.st_mode)) {
      [symHits addObject:[NSString stringWithUTF8String:symDirs[i]]];
    }
  }
  [checks addObject:mkCheck(@"2. Raw SVC Filesystem", @"DTT symlink integrity (lstat64)",
                            symHits.count == 0 ? @"PASS" : @"FAIL",
                            symHits.count == 0 ? @"0/5 system dirs symlinked" : [symHits componentsJoinedByString:@", "])];

  // 7. Raw svc sandbox write-escape checks (outside own container)
  const char *writeTargets[] = {
    "/private/dsb_probe.txt",
    "/private/var/mobile/dsb_probe.txt",
    "/private/var/tmp/dsb_probe.txt",
    "/tmp/dsb_probe.txt"
  };
  NSMutableArray<NSString *> *writeEscapes = [NSMutableArray array];
  for (size_t i = 0; i < sizeof(writeTargets) / sizeof(writeTargets[0]); ++i) {
    int e = 0;
    long fd = raw_svc(kSysOpen, (long)writeTargets[i], O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0, 0, &e);
    if (fd >= 0) {
      raw_svc(kSysClose, fd, 0, 0, 0, 0, 0, NULL);
      unlink(writeTargets[i]);
      [writeEscapes addObject:[NSString stringWithUTF8String:writeTargets[i]]];
    }
  }
  [checks addObject:mkCheck(@"2. Raw SVC Filesystem", @"svc sandbox write confinement",
                            writeEscapes.count == 0 ? @"PASS" : @"FAIL",
                            writeEscapes.count == 0
                                ? @"All 4 out-of-container writes blocked"
                                : [NSString stringWithFormat:@"Writable: %@", [writeEscapes componentsJoinedByString:@", "]])];

  // 8. Raw svc directory listing confinement (O_NONBLOCK|O_DIRECTORY)
  const char *dirTargets[] = {"/", "/private", "/private/var/mobile", "/private/var/mobile/Downloads", "/Applications"};
  NSMutableArray<NSString *> *dirEscapes = [NSMutableArray array];
  for (size_t i = 0; i < sizeof(dirTargets) / sizeof(dirTargets[0]); ++i) {
    int e = 0;
    long fd = raw_svc(kSysOpen, (long)dirTargets[i], O_RDONLY | O_NONBLOCK | O_DIRECTORY, 0, 0, 0, 0, &e);
    if (fd >= 0) {
      raw_svc(kSysClose, fd, 0, 0, 0, 0, 0, NULL);
      [dirEscapes addObject:[NSString stringWithUTF8String:dirTargets[i]]];
    }
  }
  [checks addObject:mkCheck(@"2. Raw SVC Filesystem", @"svc opendir confinement",
                            dirEscapes.count == 0 ? @"PASS" : @"FAIL",
                            dirEscapes.count == 0
                                ? @"All 5 restricted dirs blocked (EPERM)"
                                : [NSString stringWithFormat:@"Opened: %@", [dirEscapes componentsJoinedByString:@", "]])];

  // 9. Raw svc loopback port scan (Frida 27042, internal IPM ports 27043/27048/8080, SSH 22)
  uint16_t ports[] = {27042, 27043, 27048, 8080, 22};
  NSMutableArray<NSString *> *openPorts = [NSMutableArray array];
  for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); ++i) {
    int e = 0;
    long sfd = raw_svc(kSysSocket, AF_INET, SOCK_STREAM, IPPROTO_TCP, 0, 0, 0, &e);
    if (sfd >= 0) {
      struct sockaddr_in sin;
      memset(&sin, 0, sizeof(sin));
      sin.sin_len = sizeof(sin);
      sin.sin_family = AF_INET;
      sin.sin_port = htons(ports[i]);
      sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      int ce = 0;
      long cr = raw_svc(kSysConnect, sfd, (long)&sin, sizeof(sin), 0, 0, 0, &ce);
      if (cr == 0) [openPorts addObject:[NSString stringWithFormat:@"%u", ports[i]]];
      raw_svc(kSysClose, sfd, 0, 0, 0, 0, 0, NULL);
    }
  }
  [checks addObject:mkCheck(@"3. Raw SVC Network", @"svc loopback Frida/internal ports",
                            openPorts.count == 0 ? @"PASS" : @"FAIL",
                            openPorts.count == 0
                                ? @"0/5 ports reachable (27042/27043/27048/8080/22 closed)"
                                : [NSString stringWithFormat:@"Open ports: %@", [openPorts componentsJoinedByString:@", "]])];

  // 10. Memory integrity: vm_region_recurse_64 scan for RWX pages
  vm_address_t addr = 0;
  vm_size_t vmsize = 0;
  natural_t depth = 1;
  int rwxCount = 0;
  int regionCount = 0;
  while (regionCount < 4096) {
    struct vm_region_submap_info_64 info;
    mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
    kern_return_t kr = vm_region_recurse_64(mach_task_self(), &addr, &vmsize, &depth,
                                            (vm_region_recurse_info_t)&info, &count);
    if (kr != KERN_SUCCESS) break;
    if (info.is_submap) {
      depth++;
      continue;
    }
    regionCount++;
    if ((info.protection & (VM_PROT_WRITE | VM_PROT_EXECUTE)) == (VM_PROT_WRITE | VM_PROT_EXECUTE)) {
      rwxCount++;
    }
    if (vmsize == 0 || addr > UINT64_MAX - vmsize) break;
    addr += vmsize;
  }
  [checks addObject:mkCheck(@"4. Memory & Code Integrity", @"mach_vm_region RWX scan",
                            rwxCount == 0 ? @"PASS" : @"FAIL",
                            [NSString stringWithFormat:@"Scanned %d regions · RWX pages=%d", regionCount, rwxCount])];

  // 11. __TEXT,__text SHA-256 self-hash
  const struct mach_header_64 *hdr = (const struct mach_header_64 *)_dyld_get_image_header(0);
  intptr_t slide = _dyld_get_image_vmaddr_slide(0);
  NSString *textHash = @"unavailable";
  size_t textSize = 0;
  if (hdr && hdr->magic == MH_MAGIC_64) {
    const uint8_t *cmdPtr = (const uint8_t *)(hdr + 1);
    for (uint32_t i = 0; i < hdr->ncmds; ++i) {
      const struct load_command *lc = (const struct load_command *)cmdPtr;
      if (lc->cmd == LC_SEGMENT_64) {
        const struct segment_command_64 *seg = (const struct segment_command_64 *)cmdPtr;
        if (strcmp(seg->segname, "__TEXT") == 0) {
          const struct section_64 *sec = (const struct section_64 *)(seg + 1);
          for (uint32_t s = 0; s < seg->nsects; ++s) {
            if (strcmp(sec[s].sectname, "__text") == 0 && sec[s].size > 0) {
              const void *base = (const void *)(sec[s].addr + slide);
              textSize = (size_t)sec[s].size;
              textHash = sha256Hex(base, textSize);
              break;
            }
          }
        }
      }
      cmdPtr += lc->cmdsize;
    }
  }
  NSString *shortHash = textHash.length > 24 ? [textHash substringToIndex:24] : textHash;
  [checks addObject:mkCheck(@"4. Memory & Code Integrity", @"__TEXT,__text SHA-256",
                            textSize > 0 ? @"PASS" : @"FAIL",
                            [NSString stringWithFormat:@"%zuB · %@...", textSize, shortHash])];

  // 12. dladdr integrity of critical libc syscall wrappers
  const void *syms[] = {(void *)stat, (void *)open, (void *)access, (void *)sysctl, (void *)fork};
  const char *symNames[] = {"stat", "open", "access", "sysctl", "fork"};
  NSMutableArray<NSString *> *badSyms = [NSMutableArray array];
  for (size_t i = 0; i < sizeof(syms) / sizeof(syms[0]); ++i) {
    Dl_info dli;
    memset(&dli, 0, sizeof(dli));
    if (!dladdr(syms[i], &dli) || !dli.dli_fname ||
        (strstr(dli.dli_fname, "/usr/lib/system/") == NULL)) {
      [badSyms addObject:[NSString stringWithFormat:@"%s->%s", symNames[i], dli.dli_fname ?: "?"]];
    }
  }
  [checks addObject:mkCheck(@"4. Memory & Code Integrity", @"libc dladdr hook check",
                            badSyms.count == 0 ? @"PASS" : @"FAIL",
                            badSyms.count == 0 ? @"All 5 wrappers in /usr/lib/system/"
                                               : [badSyms componentsJoinedByString:@", "])];

  NSInteger pass = 0, fail = 0;
  for (NSDictionary *c in checks) {
    if ([c[@"status"] isEqualToString:@"PASS"]) pass++;
    else fail++;
  }
  NSISO8601DateFormatter *iso = [NSISO8601DateFormatter new];
  return @{
    @"app": @"DirectSyscallBench",
    @"version": @"1.0.0",
    @"timestamp": [iso stringFromDate:[NSDate date]],
    @"summary": @{@"pass": @(pass), @"fail": @(fail), @"total": @(checks.count), @"clean": @(fail == 0)},
    @"text_sha256": textHash,
    @"checks": checks
  };
}

@interface DSBViewController : UITableViewController
@property(nonatomic, strong) NSDictionary *report;
@end

@implementation DSBViewController
- (void)viewDidLoad {
  [super viewDidLoad];
  self.title = @"DirectSyscallBench";
  self.tableView.backgroundColor = [UIColor systemGroupedBackgroundColor];
  [self runAndRefresh];
}
- (void)runAndRefresh {
  self.report = runDirectSyscallSuite();
  NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
  NSString *outPath = [docs stringByAppendingPathComponent:@"directsyscall_report.json"];
  NSData *json = [NSJSONSerialization dataWithJSONObject:self.report options:NSJSONWritingPrettyPrinted error:nil];
  [json writeToFile:outPath atomically:YES];
  NSDictionary *s = self.report[@"summary"];
  UILabel *hdr = [[UILabel alloc] initWithFrame:CGRectMake(0, 0, 320, 76)];
  hdr.numberOfLines = 2;
  hdr.textAlignment = NSTextAlignmentCenter;
  hdr.font = [UIFont boldSystemFontOfSize:20];
  BOOL clean = [s[@"clean"] boolValue];
  hdr.textColor = clean ? [UIColor systemGreenColor] : [UIColor systemRedColor];
  hdr.text = [NSString stringWithFormat:@"Direct SVC #0x80 Audit\n%@/%@ PASS (%@ FAIL)", s[@"pass"], s[@"total"], s[@"fail"]];
  self.tableView.tableHeaderView = hdr;
  [self.tableView reloadData];
}
- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)section {
  return [(NSArray *)self.report[@"checks"] count];
}
- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip {
  UITableViewCell *cell = [tv dequeueReusableCellWithIdentifier:@"c"] ?: [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:@"c"];
  NSDictionary *c = self.report[@"checks"][ip.row];
  BOOL ok = [c[@"status"] isEqualToString:@"PASS"];
  cell.textLabel.text = [NSString stringWithFormat:@"[%@] %@", c[@"status"], c[@"name"]];
  cell.textLabel.textColor = ok ? [UIColor systemGreenColor] : [UIColor systemRedColor];
  cell.textLabel.font = [UIFont boldSystemFontOfSize:14];
  cell.detailTextLabel.text = c[@"detail"];
  cell.detailTextLabel.numberOfLines = 0;
  cell.detailTextLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
  return cell;
}
@end

@interface DSBSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end
@implementation DSBSceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)opts {
  UIWindowScene *ws = (UIWindowScene *)scene;
  self.window = [[UIWindow alloc] initWithWindowScene:ws];
  self.window.rootViewController = [[UINavigationController alloc] initWithRootViewController:[DSBViewController new]];
  [self.window makeKeyAndVisible];
}
@end

@interface DSBAppDelegate : UIResponder <UIApplicationDelegate>
@end
@implementation DSBAppDelegate
- (UISceneConfiguration *)application:(UIApplication *)app configurationForConnectingSceneSession:(UISceneSession *)session options:(UISceneConnectionOptions *)opts {
  UISceneConfiguration *cfg = [[UISceneConfiguration alloc] initWithName:@"Default" sessionRole:session.role];
  cfg.delegateClass = [DSBSceneDelegate class];
  return cfg;
}
@end

int main(int argc, char *argv[]) {
  @autoreleasepool {
    return UIApplicationMain(argc, argv, nil, NSStringFromClass([DSBAppDelegate class]));
  }
}
