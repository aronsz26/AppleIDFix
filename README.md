# AppleIDFix Classic

Sign in with your Apple ID again on jailbroken iOS 6: iCloud, iMessage, Game Center and the App Store, with two-factor codes.

## What it changes

### iCloud, iMessage, Game Center
iOS 6 sends your plain password to Apple, which Apple no longer accepts from old devices. AppleIDFix Classic does the modern sign-in on the device and hands iOS a short-lived token instead of the password. When Apple wants a verification code, a window asks for it.

### App Store
- Signing in works again, also with two-factor codes.
- Apps you got before can be downloaded from Purchased. If the newest version needs a newer iOS, Apple offers the last version that still runs on the device.
- Fixes "Cannot connect to iTunes Store". Apple's store settings file comes with a broken certificate, and Apple's
  servers use certificates iOS 6 doesn't treat as extended validation.
- The front page shows its rows of apps again instead of one app per line.

### iMessage on iPhones without a SIM
iOS 6 only offers the Apple ID sign-in for iMessage on devices without phone service. On an iPhone without a SIM card
the switch just flipped back. AppleIDFix Classic offers the Apple ID sign-in there. Signing out removes the iMessage
account on these iPhones, so turning iMessage on again offers the sign-in again. A SIM card the iPhone is locked
against counts as no SIM.

### Apple Push repair
iMessage needs Apple Push, and Apple Push needs the device's activation key. Devices that were restored with old
activation files often have the activation record but not the key, so iMessage can't connect. Settings shows the
Apple Push state, and if it is broken a button saves the activation files and deactivates the iPhone. iOS then
activates it again by itself within a few seconds and gets a new key. Before deactivating, the button checks that
Apple's activation service isn't reported down.

### FaceTime (beta)
iMessage and FaceTime with the same Apple ID, off by default. Both are registered in one request, like iOS 7 does, and
the call setup is fixed so current iPhones can connect. Turn it on in Settings › AppleIDFix Classic › FaceTime, send
an iMessage to someone, then sign in to FaceTime with the same Apple ID. FaceTime only signs in when iMessage found somebody
with that Apple ID in the last 24 hours, because a blocked Apple ID would lose iMessage there. While the switch is off, FaceTime stays off, because the old
way can stop iMessage for the same Apple ID.

Apple can block an Apple ID for iMessage, and the blocked ones we know of never came back. Use one you've had for a
while, but not one you can't afford to lose iMessage on.

### Certificates
Adds the root certificates iOS 6 is missing for today's Apple servers. They are removed again when the package is removed.

## Settings

Settings › AppleIDFix Classic:
- **Enabled** (on)
- **Verification code**: a window asks for it, or append it to the password
- **Apple Push**: state of Apple Push, with the repair button when it is broken, or a button that restarts Apple
  Push and iMessage when it is fine
- **Status**: whether the sign-in service is running and whether Apple reports a problem with its own services
  (from status.classicproject.app)
- **Services**: iCloud, iMessage, Game Center, App Store, each on its own
- **FaceTime** (beta, off): see above. Not shown on devices without FaceTime, like the iPhone 3GS
- **Send Report to Developer**: sends the log, recent crash reports of the sign-in services, the iPhone model and iOS
  version, installed packages and which services are signed in to report.classicproject.app, and shows a report
  number. Apple IDs are masked; passwords, codes, tokens, phone numbers and device IDs are removed before sending

## Compatibility

Made for iOS 6.0 to 6.1.6. Tested on an iPhone 3GS with iOS 6.1.6, an iPhone 4S with iOS 6.1.3 and an iPhone 5 with
iOS 6.1.4. Needs Cydia Substrate and PreferenceLoader.

## Installation

Add the Classic Project Cydia source `http://cydia.classicproject.app/` and install AppleIDFix Classic.
The current version is 1.0 beta 4.

**Update from beta 1 before you sign in.** Some accounts got locked after signing in with the first beta. It could send a
wrong password to Apple in the background when iCloud kept asking for the password. That is fixed, but we can't rule out
other reasons. Use a second Apple account, not your main one. Beta 1 can't sign in anymore.

## Known limitations

- FaceTime is a beta, tested on an iPhone 4S (6.1.3) and an iPhone 5 (6.1.4) only.
- When Apple's own servers are down, AppleIDFix Classic can't help. Apple's System Status page shows it.
- Settings may keep showing "Waiting for activation…" under iMessage while iMessage works.
- Verification codes by text message are built in but not confirmed on a real account yet.
- Buying paid apps is not tested yet.
- Apps that never had a version for iOS 6 can't be downloaded.
- Apple locks an Apple ID after too many wrong passwords or codes, and sometimes for other security reasons. Try as few
  times as possible. When Apple says an account is locked, the tweak tells you and stops trying for 15 minutes.

## Building

Host tests on a Mac (mbedTLS 3.6.8 is fetched and hash checked on first build):

```
make test        # unit tests
make mocktest    # login-test against a local fake server
```

The tweak is built with Theos over ssh on a Linux box with an armv7 toolchain (`~/toolchains/bin/ios-clang`) and the iOS 9.3 armv7 SDK (`~/builds/sdk/iPhoneOS9.3-armv7.sdk`):

```
BUILD_HOST=myhost tweak/build.sh            # debug build
BUILD_HOST=myhost tweak/build.sh release    # without +debug
```

The code is here to read and check; building and sharing your own version needs permission, see [LICENSE](LICENSE).

## How it works

- `lib/gsa` is a small GrandSlam client in C (SRP-6a, two-factor, tokens) on top of mbedTLS.
- Apple wants device data called anisette with every GrandSlam sign-in, which iOS 6 can't make. The tweak gets it from a sign-in service, using a random ID made up for the device and the version of the tweak (old versions are refused). The service never sees the Apple ID, password or codes. Those go from the iPhone straight to Apple.
- The tweak hooks the places where iOS 6 is about to send the password (accountsd and Settings, `loginDelegates` on setup.icloud.com, imagent, gamed), signs in with GrandSlam and puts the token in.
- iMessage and FaceTime: iOS 6 registers each on its own, and with one Apple ID for both Apple then finds nobody for
  iMessage. With the FaceTime switch on, the tweak translates the messages to what iOS 7 sends, one request for both.
- Apple Push: a small helper (`aif-push`) asks lockdownd for the activation identity the same way apsd does and,
  only when it is missing, backs up the activation files and deactivates through lockdownd.
- For the App Store the sign-in goes to Apple's current endpoint and the device signs the request itself with its own FairPlay. The store settings file is only accepted without a valid certificate when it came from apple.com over verified HTTPS.

## AI disclosure

AppleIDFix Classic was written mostly with Claude Code, under my direction and tested on my own devices.

## License

Copyright (c) 2026 aronsz26 / Classic Project. All rights reserved.

AppleIDFix Classic is **source available**, not open source. The code is public so you can check what it does with your Apple ID and your data. You may read it and report bugs, and use the official builds from http://cydia.classicproject.app on your own devices. You may not copy it into other projects, change it, or build and share your own version without written permission. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Uses Mbed TLS (Apache-2.0), fetched at build time.

AppleIDFix Classic is not affiliated with, endorsed by or connected to Apple Inc.
