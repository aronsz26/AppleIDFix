# AppleIDFix Classic

Sign in with your Apple ID again on jailbroken iOS 6: iCloud, iMessage, Game Center and the App Store, with two-factor codes.

## What it changes

### iCloud, iMessage, Game Center
iOS 6 sends your plain password to Apple, which Apple no longer accepts from old devices. AppleIDFix Classic does the modern sign-in on the device and hands iOS a short-lived token instead of the password. When Apple wants a verification code, a window asks for it.

### App Store
- Signing in works again, also with two-factor codes.
- Apps you got before can be downloaded from Purchased. If the newest version needs a newer iOS, Apple offers the last version that still runs on the device.
- Fixes "Cannot connect to iTunes Store", caused by a broken certificate in Apple's store settings file.

### Certificates
Adds the root certificates iOS 6 is missing for today's Apple servers. They are removed again when the package is removed.

## Settings

Settings › AppleIDFix Classic:
- **Enabled** (on) and **Log only** (off, writes a log and changes nothing)
- **Sign-in service** URL, empty = public service
- **Verification code**: a window asks for it, or append it to the password
- **Services**: iCloud, iMessage, Game Center, App Store, each on its own

## Compatibility

Made for iOS 6.0 to 6.1.6, tested on an iPhone 5 with iOS 6.1.4. Needs Cydia Substrate and PreferenceLoader.

## Installation

From the Classic Project Cydia source once it is out, or build the package yourself (see below).

## Known limitations

- FaceTime doesn't work yet. Leave it off, turning it on can stop iMessage on the same Apple ID.
- Settings may keep showing "Waiting for activation…" under iMessage while iMessage works.
- Buying paid apps and codes by text message are not tested yet.
- Apps that never had a version for iOS 6 can't be downloaded.
- Apple locks an Apple ID after too many wrong passwords or codes. Try as few times as possible.

## Building

Host tests on a Mac (mbedTLS 3.6.8 is fetched and hash checked on first build):

```
make test        # unit tests
make mocktest    # login-test against a local fake server
```

The tweak is built with Theos over ssh on a Linux box with an armv7 toolchain (`~/toolchains/bin/ios-clang`) and the iOS 9.3 armv7 SDK (`~/builds/sdk/iPhoneOS9.3-armv7.sdk`):

```
BUILD_HOST=myhost tweak/build.sh
```

## How it works

- `lib/gsa` is a small GrandSlam client in C (SRP-6a, two-factor, tokens) on top of mbedTLS.
- Apple wants device data called anisette with every GrandSlam sign-in, which iOS 6 can't make. The tweak gets it from a sign-in service, using a random ID made up for the device. The service never sees the Apple ID, password or codes. Those go from the iPhone straight to Apple.
- The tweak hooks the places where iOS 6 is about to send the password (accountsd and Settings, `loginDelegates` on setup.icloud.com, imagent, gamed), signs in with GrandSlam and puts the token in.
- For the App Store the sign-in goes to Apple's current endpoint and the device signs the request itself with its own FairPlay. The store settings file is only accepted without a valid certificate when it came from apple.com over verified HTTPS.

## License

GPL-3.0, see [LICENSE](LICENSE). Uses mbedTLS (Apache-2.0), fetched at build time.

AppleIDFix Classic is not affiliated with, endorsed by or connected to Apple Inc.
