# Changelog

All notable changes to this project will be documented in this file.

## [2.0.4](https://github.com/maxgfr/brutifi/compare/v2.0.3...v2.0.4) (2026-12-24)


### 🐛 Bug Fixes

* harden capture output and preserve crack workflow ([5ce2f6f](https://github.com/maxgfr/brutifi/commit/5ce2f6fac4e9cc073b05b28feb34532047f15120))

## [2.0.3](https://github.com/maxgfr/brutifi/compare/v2.0.2...v2.0.3) (2026-12-22)


### 🐛 Bug Fixes

* crack PMKID captures with the native CPU engine ([1c67ab5](https://github.com/maxgfr/brutifi/commit/1c67ab5f71988935b3204e08d78c016b280ed8e6))

## [2.0.2](https://github.com/maxgfr/brutifi/compare/v2.0.1...v2.0.2) (2026-12-21)


### 🐛 Bug Fixes

* keep file selections private and skip autosave on cancellation ([059da3a](https://github.com/maxgfr/brutifi/commit/059da3a65f09f7dd9082d865ffb4b39812247794))
* keep passwords out of activity logs and debug messages ([b6605cc](https://github.com/maxgfr/brutifi/commit/b6605ccd1fcf07a2d0c57878e99ca644fc7a1f85))
* preserve unreadable or incompatible preferences and show save failures ([2e841ae](https://github.com/maxgfr/brutifi/commit/2e841ae724e398a07b2210069e260742ab2b83c8))
* replace preferences atomically and report storage errors ([8365c12](https://github.com/maxgfr/brutifi/commit/8365c129d2fb7c971975fe8221273a4f5f882265))
* report panics once with the current project URL and version ([eaab251](https://github.com/maxgfr/brutifi/commit/eaab2512f6cac46d5cfae558e743604aa305fcc8))
* retain the intended 900 by 700 window size when setting the icon ([464b062](https://github.com/maxgfr/brutifi/commit/464b06294213dd36302d9f580b7fa0ac60db13c2))

## [2.0.1](https://github.com/maxgfr/brutifi/compare/v2.0.0...v2.0.1) (2026-12-20)


### 🐛 Bug Fixes

* enable font fallback so non-ASCII SSIDs render correctly ([bff1635](https://github.com/maxgfr/brutifi/commit/bff163583593966b459381278c9d653938c8eeb5))

## [2.0.0](https://github.com/maxgfr/brutifi/compare/v1.14.2...v2.0.0) (2026-01-30)


### ⚠ BREAKING CHANGES

* remove auto-attack

### ✨ Features

* add captive portal templates and server module (Sprint 3) ([7b2d8e5](https://github.com/maxgfr/brutifi/commit/7b2d8e528a0968d49503e951f6180a382f36e81c))
* Add integration tests for scan workflow and security methods ([d2dec76](https://github.com/maxgfr/brutifi/commit/d2dec769bd2f9aad22cfe27e4f6db4375b20589f))
* add PMKID support for client-less attacks and enhance capture progress tracking ([00a1637](https://github.com/maxgfr/brutifi/commit/00a16377faaadfae86d3b977792b45ef0fdee526))
* implement Evil Twin core module (Sprint 3 - WIP) ([198d803](https://github.com/maxgfr/brutifi/commit/198d803d6645ebc878c65a228d91d678439f66c8))
* implement WPA3-SAE support (Sprint 2) ([30c2a6e](https://github.com/maxgfr/brutifi/commit/30c2a6e9ab9a4418cc0534954b75081557fb6262))
* implement WPS attacks (Pixie-Dust and PIN brute-force) ([b3af419](https://github.com/maxgfr/brutifi/commit/b3af419f6938308519072467948904d5397b8a08))
* remove auto-attack ([f174478](https://github.com/maxgfr/brutifi/commit/f174478b5c25dc0572693b9f63daff1d7fcc3fe6))


### 🐛 Bug Fixes

* Remove outdated HTML templates for various router brands (Linksys, NETGEAR, TP-LINK, Generic) to streamline codebase and improve maintainability. ([9f48957](https://github.com/maxgfr/brutifi/commit/9f489572c224ad04b101a5e99a1c0c282c0cccba))
* Update display name formatting for WPS Pixie Dust attack type ([9a26f35](https://github.com/maxgfr/brutifi/commit/9a26f359bc509b64e97fc2b3c53f848ac01c65e5))


### 📝 Documentation

* update README with WPA3-SAE features ([a3a4e63](https://github.com/maxgfr/brutifi/commit/a3a4e6304ab36a4f9e70a5fc74e2caee98878c03))


### ♻️ Code Refactoring

* Update CI commands in AGENTS.md for clarity and consistency; improve code formatting checks ([a1b0def](https://github.com/maxgfr/brutifi/commit/a1b0defabdcc2426debb36a11338a592e9c3916e))

## [1.14.2](https://github.com/maxgfr/brutifi/compare/v1.14.1...v1.14.2) (2026-01-25)


### 🐛 Bug Fixes

* correct syntax for heredoc in Info.plist generation ([8c5d995](https://github.com/maxgfr/brutifi/commit/8c5d995549b00ab89eea380b7bd44c4cf258ebcb))

## [1.14.1](https://github.com/maxgfr/brutifi/compare/v1.14.0...v1.14.1) (2026-01-25)


### 🐛 Bug Fixes

* swap @semantic-release/git and @semantic-release/github configurations ([4bb25ed](https://github.com/maxgfr/brutifi/commit/4bb25ed221ce1f86e0f4f30ed03945d10a832aa3))

## [1.14.0](https://github.com/maxgfr/brutifi/compare/v1.13.0...v1.14.0) (2026-01-25)


### ✨ Features

* add macOS support for relaunch environment and improve hashcat command execution ([6df1d29](https://github.com/maxgfr/brutifi/commit/6df1d2903288edb5eab2ef9685568b69967c0a8a))
* Implement crack handlers for password cracking operations ([21983f4](https://github.com/maxgfr/brutifi/commit/21983f42f46da07487a0d0aad5938e63432f42da))


### ♻️ Code Refactoring

* state persistence and clean up unused code in app and screens ([5774075](https://github.com/maxgfr/brutifi/commit/5774075201ac85546e88b09a62b1f6c81cdecb62))

## [1.13.0](https://github.com/maxgfr/brutifi/compare/v1.12.0...v1.13.0) (2026-01-23)


### ✨ Features

* add Windows API support for DLL detection and improve logging functionality ([0c9baaf](https://github.com/maxgfr/brutifi/commit/0c9baafe3733720089fecb4a2fc11fec38966020))

## [1.12.0](https://github.com/maxgfr/brutifi/compare/v1.11.0...v1.12.0) (2026-01-20)


### ✨ Features

* external tool detection and improve WiFi handling ([8b2a5a8](https://github.com/maxgfr/brutifi/commit/8b2a5a8335059107d82eb9ee35eb1bd20c2c16cb))

## [1.11.0](https://github.com/maxgfr/brutifi/compare/v1.10.0...v1.11.0) (2026-01-20)


### ✨ Features

* Refactor app initialization for macOS and non-macOS environments ([e616c85](https://github.com/maxgfr/brutifi/commit/e616c855837448947ac49f6b657b77f5920e5829))

## [1.10.0](https://github.com/maxgfr/brutifi/compare/v1.9.0...v1.10.0) (2026-01-19)


### ✨ Features

* Implement admin mode functionality and user prompts for macOS ([9d51201](https://github.com/maxgfr/brutifi/commit/9d51201874a7c88ca7728d2511dea691d1973153))

## [1.9.0](https://github.com/maxgfr/brutifi/compare/v1.8.0...v1.9.0) (2026-01-19)


### ✨ Features

* Preserve user context when relaunching as root on macOS ([f5bb99c](https://github.com/maxgfr/brutifi/commit/f5bb99c15f95b9f579ee4da28af28aeb8070988b))

## [1.8.0](https://github.com/maxgfr/brutifi/compare/v1.7.1...v1.8.0) (2026-01-19)


### ✨ Features

* Enhance macOS support with admin privileges request and add application icon ([cff576a](https://github.com/maxgfr/brutifi/commit/cff576af8ca376192a885045c11f7c294bb87107))

## [1.7.1](https://github.com/maxgfr/brutifi/compare/v1.7.0...v1.7.1) (2026-01-19)


### ♻️ Code Refactoring

* Update acknowledgments section and consolidate inspiration content in README ([c81ebfd](https://github.com/maxgfr/brutifi/commit/c81ebfdb1d955f3be39b6df82a53c9bc2b4e2570))

## [1.7.0](https://github.com/maxgfr/brutifi/compare/v1.6.0...v1.7.0) (2026-01-19)


### ✨ Features

* Add Hashcat support for GPU-accelerated cracking ([c52a461](https://github.com/maxgfr/brutifi/commit/c52a461f4e3fdd6b3448624a47533a4126d61e3b))
* Add interface selection to ScanCaptureScreen and update BruteforceApp initialization ([88cd594](https://github.com/maxgfr/brutifi/commit/88cd594686f54f81de2c177d203eacc0dc267eb7))
* Add progress counts parsing and handle existing capture file removal in capture_async ([039ae45](https://github.com/maxgfr/brutifi/commit/039ae45bff77a3cd4f050fc06dce5035b29d9856))
* optimize bruteforce engine and cryptographic functions for performance ([d662fbf](https://github.com/maxgfr/brutifi/commit/d662fbf3c2f1d81cb7635c41e2e1e064fb3d6923))
* Refactor macOS app bundle creation and update README for BrutiFi ([ea48b87](https://github.com/maxgfr/brutifi/commit/ea48b87b185021908547a28ddcbc0292dcaed307))
* Update references to BrutiFi in macOS scripts and remove unused capture progress data ([bb46278](https://github.com/maxgfr/brutifi/commit/bb462784424eb9a5c5d2673c0965dcb5bd4addd4))

## [1.6.0](https://github.com/maxgfr/brutyfi/compare/v1.5.0...v1.6.0) (2026-01-18)


### ✨ Features

* rename project to BrutyFi and update related references ([296950f](https://github.com/maxgfr/brutyfi/commit/296950f30af779435edefd7f0c11720426660ddb))

## [1.5.0](https://github.com/maxgfr/bruteforce-wifi/compare/v1.4.2...v1.5.0) (2026-01-18)


### ✨ Features

* enhance channel detection and logging during traffic capture ([83a7c8f](https://github.com/maxgfr/bruteforce-wifi/commit/83a7c8f0924db257c3f70855964c0eede745839a))
* update file handling to support .pcap format and enhance capture file selection ([31155c2](https://github.com/maxgfr/bruteforce-wifi/commit/31155c2e9f1cc79ccd794b86137e0781a0de1cce))

## [1.4.2](https://github.com/maxgfr/bruteforce-wifi/compare/v1.4.1...v1.4.2) (2026-01-17)


### 🐛 Bug Fixes

* replace filter and next with find for improved readability in digit extraction ([0357ecc](https://github.com/maxgfr/bruteforce-wifi/commit/0357ecc05545b5fd8501076c0d2cdf6793c83c1b))

## [1.4.1](https://github.com/maxgfr/bruteforce-wifi/compare/v1.4.0...v1.4.1) (2026-01-17)


### 🐛 Bug Fixes

* improve app bundle signing process and update capture instructions for macOS ([e6f68a0](https://github.com/maxgfr/bruteforce-wifi/commit/e6f68a04e91905c96c8ebefdbfe2fee0bbec970f))

## [1.4.0](https://github.com/maxgfr/bruteforce-wifi/compare/v1.3.3...v1.4.0) (2026-01-17)


### ✨ Features

* **macOS:** add launcher script for root privileges and update binary naming ([46a5b64](https://github.com/maxgfr/bruteforce-wifi/commit/46a5b648f1c30b6e5b59037db4e23fa699dd5cab))

## [1.3.3](https://github.com/maxgfr/bruteforce-wifi/compare/v1.3.2...v1.3.3) (2026-01-17)


### 🐛 Bug Fixes

* **ci:** ensure push trigger is defined for main branch ([2994b0e](https://github.com/maxgfr/bruteforce-wifi/commit/2994b0ec1b04e3d51aa3a571dcf72e6534f8f0ed))


### ♻️ Code Refactoring

* **ci,release:** remove push trigger from CI and update semantic-release setup ([49f6a13](https://github.com/maxgfr/bruteforce-wifi/commit/49f6a1353d22d8fef6d3a000409fafdc7b7adb36))

## [1.3.2](https://github.com/maxgfr/bruteforce-wifi/compare/v1.3.1...v1.3.2) (2026-01-17)


### ♻️ Code Refactoring

* **ci:** streamline Clippy command and improve capture logic for non-Windows systems ([5863eb5](https://github.com/maxgfr/bruteforce-wifi/commit/5863eb50c4f6bb28ab282554fb9a5b78873df3e7))

## [1.3.1](https://github.com/maxgfr/bruteforce-wifi/compare/v1.3.0...v1.3.1) (2026-01-17)


### ♻️ Code Refactoring

* **ui,core,ci:** unify scan and capture screens with performance improvements ([a6d4221](https://github.com/maxgfr/bruteforce-wifi/commit/a6d4221375efdbd3a345c748a0317ba0766a9b8f))

## [1.3.0](https://github.com/maxgfr/bruteforce-wifi/compare/v1.2.0...v1.3.0) (2026-01-17)


### ✨ Features

* Enhance CI workflow, improve error handling, and optimize performance across multiple modules ([c66c7cc](https://github.com/maxgfr/bruteforce-wifi/commit/c66c7ccf29741304b05d59315d87b24964974c6c))

## [1.2.0](https://github.com/maxgfr/bruteforce-wifi/compare/v1.1.0...v1.2.0) (2026-01-17)


### ✨ Features

* Enhance handshake loading with panic protection in cracking functions ([2944092](https://github.com/maxgfr/bruteforce-wifi/commit/29440929111b7eb85fcd5bb1e12cbec171d1ffee))
* Implement optimized background workers for password cracking ([e0257c1](https://github.com/maxgfr/bruteforce-wifi/commit/e0257c1dc11e0e7b33b603b213940c50d93de50c))

## [1.1.0](https://github.com/maxgfr/bruteforce-wifi/compare/v1.0.0...v1.1.0) (2026-01-16)


### ✨ Features

* Update dependencies and enhance network scanning functionality ([dc02c1c](https://github.com/maxgfr/bruteforce-wifi/commit/dc02c1c3baf5244eca84544eb5c1bd6f6e9112f6))

## 1.0.0 (2026-01-15)


### ✨ Features

* Add Crack Screen for WPA/WPA2 password cracking ([ce77dd6](https://github.com/maxgfr/bruteforce-wifi/commit/ce77dd6b9e433520dd85711b3837b7f9c0af384a))
* Add direct .pcap file parsing and simplify architecture ([bef5afd](https://github.com/maxgfr/bruteforce-wifi/commit/bef5afd5a5a95e5d804d005ac8d85d9be4266152))
* Add native ARM64 support and improve capture logging ([a42e55c](https://github.com/maxgfr/bruteforce-wifi/commit/a42e55c5216a1affb1bfbae3a3f7bd7246d1b92e))
* Implement CLI for WiFi bruteforce tool with wordlist and numeric modes ([5eb116a](https://github.com/maxgfr/bruteforce-wifi/commit/5eb116aa68b4049eee58bf45de0745fb40800f51))
* Update CLI to target networks by SSID instead of index ([40ddee6](https://github.com/maxgfr/bruteforce-wifi/commit/40ddee648765f2a566c6d292abf826781f9ea21b))


### ⚡ Performance Improvements

* Optimize crypto operations for offline WPA/WPA2 cracking ([33a6669](https://github.com/maxgfr/bruteforce-wifi/commit/33a66697aca4b2fd5031d04d8a68dae4aad74a88))

This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) and uses [Conventional Commits](https://www.conventionalcommits.org/).
