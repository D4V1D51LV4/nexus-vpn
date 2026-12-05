# Gera clients/android/app/libs/nexuscore.aar (núcleo Go via gomobile).
# Requisitos: Go, Android SDK + NDK, JDK 17. Uso: powershell -File scripts\build-android-core.ps1
$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $env:ANDROID_HOME) { $env:ANDROID_HOME = "$env:LOCALAPPDATA\Android\Sdk" }
if (-not $env:ANDROID_NDK_HOME) {
  $ndk = Get-ChildItem "$env:ANDROID_HOME\ndk" -Directory | Sort-Object Name -Descending | Select-Object -First 1
  $env:ANDROID_NDK_HOME = $ndk.FullName
}
if (-not $env:JAVA_HOME) { $env:JAVA_HOME = "C:\Program Files\Java\jdk-17.0.19" }
$gobin = Join-Path (go env GOPATH) "bin"
if (-not (Test-Path "$gobin\gomobile.exe")) {
  go install golang.org/x/mobile/cmd/gomobile@latest
  go install golang.org/x/mobile/cmd/gobind@latest
}
$env:PATH = "$gobin;$env:PATH"
Push-Location $root
try {
  New-Item -ItemType Directory -Force clients\android\app\libs | Out-Null
  gomobile bind -target "android/arm64,android/arm,android/amd64" -androidapi 29 -trimpath -ldflags "-s -w" `
    -o clients\android\app\libs\nexuscore.aar ./clients/mobile
  Remove-Item -ErrorAction SilentlyContinue clients\android\app\libs\nexuscore-sources.jar
} finally { Pop-Location }
