# Swift and native iOS

Swift is detected automatically. Scan the repository root containing the Xcode
project or Swift package with the normal offline CLI.

```sh
secdiagram --dir /path/to/ios-app --offline --format json,md,mermaid,sarif
secdiagram studio serve --dir /path/to/ios-app --user analyst
```

Use `--include` and `--exclude` to scope large repositories. Include the project,
lockfiles and configuration resources if you want their evidence in the report.
Use `--no-security` to generate an architecture inventory without findings.

- Swift declarations include types, extensions, functions, initializers and
  SwiftUI body properties. Recognized markers include `@main`, `@Model`,
  `@Observable` and `@MainActor`. Simple typed references, receivers and
  constructor calls provide evidence for MVVM and SwiftData links.
- `graph.json` exposes Apple framework imports, Xcode build-setting literals,
  SwiftPM targets and dependency declarations, SwiftPM pins, CocoaPods declarations
  and installed versions, property-list resources and localizations under
  `meta.swift`. SwiftPM and CocoaPods inventory files are inspected if present.
- The C4 overview groups detected app entry points, views, view models, services
  and SwiftData models. Studio displays Swift metadata on **Overview** and
  architecture, configuration findings and source evidence on **Investigate**.
- Security checks cover explicit ATS exceptions, enabled debug entitlements and
  deprecated always-accessible Keychain constants. Scope and verify findings
  using the app's effective release settings. Binary plist and SwiftPM lock
  references use a file-level citation at line 1.

Analysis is lexical and static. Swift macros, build-setting substitution,
conditional compilation, overload dispatch, generated Xcode settings and runtime
behavior require review. The analyzer reads available files without invoking
Xcode, SwiftPM or CocoaPods. Dependency inventory describes declarations and pins.
