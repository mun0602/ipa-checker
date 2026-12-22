// WebViewFingerprintBench: In-App WKWebView Fingerprint Probe (WebGL/Canvas/Audio/WebRTC) + Live CoreMotion/UITouch Visualizer
#import <UIKit/UIKit.h>
#import <CoreMotion/CoreMotion.h>
#import <WebKit/WebKit.h>

static NSString *const kLocalProbeHTML = @""
"<!doctype html><html><head><meta name='viewport' content='width=device-width,initial-scale=1'>"
"<style>body{font-family:-apple-system,monospace;font-size:12px;background:#111;color:#eee;padding:10px;margin:0}"
"h3{margin:8px 0 4px;color:#4ade80}pre{white-space:pre-wrap;word-break:break-all;background:#1c1c1e;padding:8px;border-radius:8px}</style>"
"</head><body><h3>WKWebView Fingerprint Probe</h3><pre id='out'>Running...</pre><script>"
"async function sha256(str){const buf=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(str));"
"return Array.from(new Uint8Array(buf)).map(b=>b.toString(16).padStart(2,'0')).join('');}"
"async function run(){"
"const res={ua:navigator.userAgent,platform:navigator.platform,cores:navigator.hardwareConcurrency,"
"touchPoints:navigator.maxTouchPoints,webdriver:!!navigator.webdriver,langs:navigator.languages,"
"screen:screen.width+'x'+screen.height+'@'+devicePixelRatio+'x',colorDepth:screen.colorDepth,"
"tz:Intl.DateTimeFormat().resolvedOptions().timeZone};"
"try{const c=document.createElement('canvas');c.width=240;c.height=60;const x=c.getContext('2d');"
"x.fillStyle='#f60';x.fillRect(10,10,120,40);x.fillStyle='#069';x.font='16px Arial';x.fillText('IPM-Canvas-2026',14,35);"
"res.canvasHash=(await sha256(c.toDataURL())).slice(0,24);}catch(e){res.canvasErr=''+e;}"
"try{const g=document.createElement('canvas').getContext('webgl2')||document.createElement('canvas').getContext('webgl');"
"if(g){const dbg=g.getExtension('WEBGL_debug_renderer_info');"
"res.webglVersion=g.getParameter(g.VERSION);"
"res.webglVendor=dbg?g.getParameter(dbg.UNMASKED_VENDOR_WEBGL):g.getParameter(g.VENDOR);"
"res.webglRenderer=dbg?g.getParameter(dbg.UNMASKED_RENDERER_WEBGL):g.getParameter(g.RENDERER);"
"res.maxTex=g.getParameter(g.MAX_TEXTURE_SIZE);"
"res.extCount=(g.getSupportedExtensions()||[]).length;"
"res.webglHash=(await sha256(JSON.stringify([res.webglVendor,res.webglRenderer,res.maxTex,res.extCount]))).slice(0,24);"
"}else{res.webglRenderer='none';}}catch(e){res.webglErr=''+e;}"
"try{const AC=window.OfflineAudioContext||window.webkitOfflineAudioContext;"
"const ac=new AC(1,4410,44100);const osc=ac.createOscillator();osc.type='triangle';osc.frequency.value=10000;"
"const comp=ac.createDynamicsCompressor();osc.connect(comp);comp.connect(ac.destination);osc.start(0);"
"const buf=await ac.startRendering();const ch=buf.getChannelData(0);let sum=0;for(let i=450;i<500;i++)sum+=Math.abs(ch[i]);"
"res.audioFingerprint=sum.toFixed(8);}catch(e){res.audioErr=''+e;}"
"res.webrtcCandidates=[];try{const pc=new RTCPeerConnection({iceServers:[]});pc.createDataChannel('d');"
"const offer=await pc.createOffer();await pc.setLocalDescription(offer);"
"await new Promise(r=>{const t=setTimeout(r,600);pc.onicecandidate=e=>{if(e.candidate)res.webrtcCandidates.push(e.candidate.candidate);else{clearTimeout(t);r();}};});"
"pc.close();}catch(e){res.webrtcErr=''+e;}"
"document.getElementById('out').textContent=JSON.stringify(res,null,2);"
"if(window.webkit&&window.webkit.messageHandlers&&window.webkit.messageHandlers.fp)window.webkit.messageHandlers.fp.postMessage(res);"
"}run();</script></body></html>";

@interface TouchOverlayView : UIView
@property(nonatomic, copy) void (^onTouch)(UITouch *t);
@end
@implementation TouchOverlayView
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
  return [super hitTest:point withEvent:event];
}
- (void)touchesBegan:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
  if (self.onTouch && touches.anyObject) self.onTouch(touches.anyObject);
  [super touchesBegan:touches withEvent:event];
}
- (void)touchesMoved:(NSSet<UITouch *> *)touches withEvent:(UIEvent *)event {
  if (self.onTouch && touches.anyObject) self.onTouch(touches.anyObject);
  [super touchesMoved:touches withEvent:event];
}
@end

@interface WVFViewController : UIViewController <WKScriptMessageHandler>
@property(nonatomic, strong) WKWebView *webView;
@property(nonatomic, strong) UILabel *sensorLabel;
@property(nonatomic, strong) CMMotionManager *motion;
@property(nonatomic, strong) NSMutableDictionary *lastReport;
@property(nonatomic, assign) double lastAx, lastAy, lastAz, lastGx, lastGy, lastGz, peakAccelDelta;
@property(nonatomic, assign) NSInteger motionSamples;
@property(nonatomic, copy) NSString *lastTouchInfo;
@end

@implementation WVFViewController
- (void)viewDidLoad {
  [super viewDidLoad];
  self.title = @"WebViewFP + Motion";
  self.view.backgroundColor = [UIColor systemBackgroundColor];
  self.lastReport = [NSMutableDictionary dictionary];
  self.lastTouchInfo = @"Touch pad below to inspect UITouch + CoreMotion impulse";

  UISegmentedControl *seg = [[UISegmentedControl alloc] initWithItems:@[@"Local", @"BrowserLeaks", @"Iphey", @"CreepJS"]];
  seg.selectedSegmentIndex = 0;
  [seg addTarget:self action:@selector(tabChanged:) forControlEvents:UIControlEventValueChanged];
  self.navigationItem.titleView = seg;

  WKWebViewConfiguration *cfg = [WKWebViewConfiguration new];
  [cfg.userContentController addScriptMessageHandler:self name:@"fp"];
  self.webView = [[WKWebView alloc] initWithFrame:CGRectZero configuration:cfg];
  self.webView.translatesAutoresizingMaskIntoConstraints = NO;
  [self.view addSubview:self.webView];

  TouchOverlayView *pad = [TouchOverlayView new];
  pad.translatesAutoresizingMaskIntoConstraints = NO;
  pad.backgroundColor = [UIColor secondarySystemBackgroundColor];
  __weak typeof(self) ws = self;
  pad.onTouch = ^(UITouch *t) {
    CGPoint pt = [t locationInView:ws.view];
    ws.lastTouchInfo = [NSString stringWithFormat:@"Touch (%.0f,%.0f) r=%.1f±%.1f force=%.2f",
                        pt.x, pt.y, t.majorRadius, t.majorRadiusTolerance, t.force];
    [ws refreshSensorLabel];
  };
  [self.view addSubview:pad];

  self.sensorLabel = [UILabel new];
  self.sensorLabel.translatesAutoresizingMaskIntoConstraints = NO;
  self.sensorLabel.numberOfLines = 4;
  self.sensorLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
  self.sensorLabel.textColor = [UIColor labelColor];
  [pad addSubview:self.sensorLabel];

  [NSLayoutConstraint activateConstraints:@[
    [self.webView.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
    [self.webView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
    [self.webView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
    [self.webView.bottomAnchor constraintEqualToAnchor:pad.topAnchor],
    [pad.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
    [pad.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
    [pad.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor],
    [pad.heightAnchor constraintEqualToConstant:110],
    [self.sensorLabel.topAnchor constraintEqualToAnchor:pad.topAnchor constant:8],
    [self.sensorLabel.leadingAnchor constraintEqualToAnchor:pad.leadingAnchor constant:10],
    [self.sensorLabel.trailingAnchor constraintEqualToAnchor:pad.trailingAnchor constant:-10],
    [self.sensorLabel.bottomAnchor constraintEqualToAnchor:pad.bottomAnchor constant:-8],
  ]];

  self.motion = [CMMotionManager new];
  if (self.motion.accelerometerAvailable) {
    self.motion.accelerometerUpdateInterval = 0.05;
    [self.motion startAccelerometerUpdatesToQueue:[NSOperationQueue mainQueue]
                                      withHandler:^(CMAccelerometerData *d, NSError *e) {
      if (!d) return;
      double mag = sqrt(d.acceleration.x*d.acceleration.x + d.acceleration.y*d.acceleration.y + d.acceleration.z*d.acceleration.z);
      double delta = fabs(mag - 1.0);
      if (delta > ws.peakAccelDelta) ws.peakAccelDelta = delta;
      ws.lastAx = d.acceleration.x; ws.lastAy = d.acceleration.y; ws.lastAz = d.acceleration.z;
      ws.motionSamples++;
      [ws refreshSensorLabel];
    }];
  }
  if (self.motion.gyroAvailable) {
    self.motion.gyroUpdateInterval = 0.05;
    [self.motion startGyroUpdatesToQueue:[NSOperationQueue mainQueue]
                             withHandler:^(CMGyroData *d, NSError *e) {
      if (!d) return;
      ws.lastGx = d.rotationRate.x; ws.lastGy = d.rotationRate.y; ws.lastGz = d.rotationRate.z;
    }];
  }
  [self refreshSensorLabel];
  [self.webView loadHTMLString:kLocalProbeHTML baseURL:[NSURL URLWithString:@"https://localhost/"]];
}

- (void)refreshSensorLabel {
  self.sensorLabel.text = [NSString stringWithFormat:
      @"CoreMotion (n=%ld) peak|g-1|=%.4fg\nAccel: (%.4f, %.4f, %.4f)g\nGyro:  (%.4f, %.4f, %.4f) rad/s\n%@",
      (long)self.motionSamples, self.peakAccelDelta,
      self.lastAx, self.lastAy, self.lastAz, self.lastGx, self.lastGy, self.lastGz, self.lastTouchInfo];
}

- (void)tabChanged:(UISegmentedControl *)seg {
  if (seg.selectedSegmentIndex == 0) {
    [self.webView loadHTMLString:kLocalProbeHTML baseURL:[NSURL URLWithString:@"https://localhost/"]];
  } else {
    NSArray *urls = @[@"", @"https://browserleaks.com/webgl", @"https://iphey.com", @"https://abrahamjuliot.github.io/creepjs/"];
    [self.webView loadRequest:[NSURLRequest requestWithURL:[NSURL URLWithString:urls[seg.selectedSegmentIndex]]]];
  }
}

- (void)userContentController:(WKUserContentController *)ucc didReceiveScriptMessage:(WKScriptMessage *)msg {
  if (![msg.name isEqualToString:@"fp"] || ![msg.body isKindOfClass:[NSDictionary class]]) return;
  NSISO8601DateFormatter *iso = [NSISO8601DateFormatter new];
  NSDictionary *rep = @{
    @"app": @"WebViewFingerprintBench",
    @"version": @"1.0.0",
    @"timestamp": [iso stringFromDate:[NSDate date]],
    @"webview": msg.body,
    @"motion": @{
      @"samples": @(self.motionSamples),
      @"peakAccelDelta": @(self.peakAccelDelta),
      @"accel": @[@(self.lastAx), @(self.lastAy), @(self.lastAz)],
      @"gyro": @[@(self.lastGx), @(self.lastGy), @(self.lastGz)],
    }
  };
  NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
  NSString *outPath = [docs stringByAppendingPathComponent:@"webviewfp_report.json"];
  NSData *json = [NSJSONSerialization dataWithJSONObject:rep options:NSJSONWritingPrettyPrinted error:nil];
  [json writeToFile:outPath atomically:YES];
}
@end

@interface WVFSceneDelegate : UIResponder <UIWindowSceneDelegate>
@property(nonatomic, strong) UIWindow *window;
@end
@implementation WVFSceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)opts {
  UIWindowScene *ws = (UIWindowScene *)scene;
  self.window = [[UIWindow alloc] initWithWindowScene:ws];
  self.window.rootViewController = [[UINavigationController alloc] initWithRootViewController:[WVFViewController new]];
  [self.window makeKeyAndVisible];
}
@end

@interface WVFAppDelegate : UIResponder <UIApplicationDelegate>
@end
@implementation WVFAppDelegate
- (UISceneConfiguration *)application:(UIApplication *)app configurationForConnectingSceneSession:(UISceneSession *)session options:(UISceneConnectionOptions *)opts {
  UISceneConfiguration *cfg = [[UISceneConfiguration alloc] initWithName:@"Default" sessionRole:session.role];
  cfg.delegateClass = [WVFSceneDelegate class];
  return cfg;
}
@end

int main(int argc, char *argv[]) {
  @autoreleasepool {
    return UIApplicationMain(argc, argv, nil, NSStringFromClass([WVFAppDelegate class]));
  }
}
