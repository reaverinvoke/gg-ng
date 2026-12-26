module github.com/gg-ng/gg-ng/gui

go 1.27

require (
	github.com/gg-ng/gg-ng v0.0.0
	github.com/wailsapp/wails/v3 v3.2.0
)

require (
	github.com/andybalholm/brotli v1.2.3 // indirect
	github.com/coder/websocket v1.8.14 // indirect
	github.com/ebitengine/purego v0.11.3 // indirect
	github.com/go-ole/go-ole v1.3.0 // indirect
	github.com/godbus/dbus/v5 v5.2.2 // indirect
	github.com/klauspost/compress v1.20.2 // indirect
	github.com/klauspost/cpuid/v2 v2.3.0 // indirect
	github.com/refraction-networking/utls v1.8.2 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/term v0.49.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	lukechampine.com/blake3 v1.4.1 // indirect
)

// The GUI consumes the library in-repo; outside a go.work checkout this
// replace pins it to the parent directory.
replace github.com/gg-ng/gg-ng => ../
