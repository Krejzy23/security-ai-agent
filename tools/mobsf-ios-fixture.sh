#!/bin/sh
# Build our own disposable iOS test application for static analysis on macOS.
set -eu
project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
fixture="$project_root/data/lab-ios-fixture"
mkdir -p "$fixture/artifacts"
[ ! -e "$fixture/artifacts/mobsf-test.ipa" ] || { printf '%s\n' 'Existing fixture retained. Remove it explicitly before rebuilding.' >&2; exit 1; }
stage=$(mktemp -d "${TMPDIR:-/tmp}/appsec-ios-fixture.XXXXXX")
trap 'rm -rf "$stage"' EXIT HUP INT TERM
app="$stage/Payload/AppSecIOSFixture.app"
mkdir -p "$app"
cat > "$stage/main.m" <<'EOF'
#import <UIKit/UIKit.h>

@interface FixtureDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation FixtureDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)launchOptions {
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    UIViewController *controller = [[UIViewController alloc] init];
    controller.view.backgroundColor = UIColor.systemBackgroundColor;
    UILabel *label = [[UILabel alloc] initWithFrame:controller.view.bounds];
    label.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    label.text = @"AppSec iOS fixture";
    label.textAlignment = NSTextAlignmentCenter;
    [controller.view addSubview:label];
    self.window.rootViewController = controller;
    [self.window makeKeyAndVisible];
    return YES;
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(FixtureDelegate.class));
    }
}
EOF
cat > "$app/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>en</string>
    <key>CFBundleDisplayName</key><string>AppSec iOS Fixture</string>
    <key>CFBundleExecutable</key><string>AppSecIOSFixture</string>
    <key>CFBundleIdentifier</key><string>local.appsec.iosfixture</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>AppSecIOSFixture</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>1.0</string>
    <key>CFBundleVersion</key><string>1</string>
    <key>CFBundleSupportedPlatforms</key><array><string>iPhoneOS</string></array>
    <key>MinimumOSVersion</key><string>15.0</string>
    <key>UIDeviceFamily</key><array><integer>1</integer><integer>2</integer></array>
    <key>LSRequiresIPhoneOS</key><true/>
    <!-- Deliberately permissive ATS policy to exercise a static finding. This app makes no network requests. -->
    <key>NSAppTransportSecurity</key>
    <dict><key>NSAllowsArbitraryLoads</key><true/></dict>
</dict>
</plist>
EOF
sdk=$(xcrun --sdk iphoneos --show-sdk-path)
# The explicit target builds a device Mach-O without provisioning or a simulator.
xcrun --sdk iphoneos clang -target arm64-apple-ios15.0 -isysroot "$sdk" -fobjc-arc \
    -framework UIKit -framework Foundation "$stage/main.m" -o "$app/AppSecIOSFixture"
/usr/bin/plutil -lint "$app/Info.plist"
/usr/bin/codesign --force --sign - --timestamp=none "$app"
/usr/bin/codesign --verify --strict "$app"
/usr/bin/file "$app/AppSecIOSFixture"
(cd "$stage" && /usr/bin/zip -qr appsec-ios-fixture.ipa Payload)
cp "$stage/appsec-ios-fixture.ipa" "$fixture/artifacts/mobsf-test.ipa"
/usr/bin/shasum -a 256 "$fixture/artifacts/mobsf-test.ipa"
