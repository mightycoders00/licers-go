# licers for Go

License-key verification for **Go** apps, against [Licers](https://licers.com): CLIs, servers, desktop tools, agents.

Every answer from the license server is **Ed25519-signed** with your account key and checked here (`crypto/ed25519`), with a fresh random nonce per call, so a cracked "fake license server", an edited response or a replayed one is refused. Standard library only, no dependencies.

```sh
go get licers.com/go/licers
```

## Quick start

```go
client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{
	ProductID:  "YOUR_PRODUCT_ID", // rejects keys for your other products
	AppVersion: "2.4.1",           // shows in Analytics -> App versions
})
if err != nil {
	log.Fatal(err)
}

result, err := client.Validate(ctx, "PY-XXXXXXXXXXXXXXXX")
switch {
case licers.IsNetwork(err):
	// offline or an outage: retry, or apply a grace period
case err != nil:
	// forged/replayed answer, wrong product...: do not trust it
case !result.Valid:
	fmt.Println("Not licensed:", result.Error)
case result.FeatureBool("pro"):
	// unlock pro features
}
```

`Validate` returns a result with `Valid == false` (and a nil error) when the server refuses the key. Every error is a `*licers.Error`; test it with `errors.Is(err, licers.ErrSignature)`, `licers.ErrNetwork`, `licers.ErrProductMismatch` and the rest, or with `licers.IsNetwork` / `licers.IsRefusal`. A `Client` is safe for concurrent use, and every call takes a `context.Context`.

## Everything else

```go
// Usage credits (all or nothing)
usage, err := client.RecordUsage(ctx, key, 1)    // errors.Is(err, licers.ErrUsageExceeded)

// Remote variables (set on the dashboard; delivered only to valid keys)
url, ok, err := client.GetVariable(ctx, key, "download_url")

// Floating / concurrent seats: heartbeats in the background until Stop
session, err := client.StartSession(ctx, key, func(reason string) { log.Print("seat lost: ", reason) })
defer session.Stop()
session.EnsureActive()                           // ErrSeatUnavailable once lost

// Updates (the "no update" answer is signed too; DownloadURL is NOT signed)
update, err := client.CheckUpdate(ctx, key, "2.4.1", "stable")

// Offline license files (.lic), zero network
lic, err := licers.VerifyOfflineLicense("YOUR_PUBLIC_KEY", "license.lic", &licers.OfflineOptions{ProductID: "YOUR_PRODUCT_ID"})
```

A floating session decides it has lost the seat only from signed evidence. If the server can't be reached it keeps the seat until its last signed expiry, then gives it up. Entitlements and variables are read only from the signed copy, redirects are never followed (also with your own `Options.HTTPClient`), and a 5xx is reported as an outage (`ErrServer`), not as an invalid key.

## Device id

`licers.HWID()` is SHA-256 of `"licers:"` + the OS machine id (Windows `MachineGuid`, Linux `/etc/machine-id`, macOS `IOPlatformUUID`). Every Licers SDK computes the same value on the same machine. Where none can be read, a random id is stored once in the user's data folder. Set `Options.HWID` to use your own.

## Tests

```sh
go test ./...
```

The tests start `../testkit/fake-server.mjs` (needs Node). It signs with a real Ed25519 key and misbehaves on purpose: forged, unsigned and replayed answers, the wrong product, 5xx, redirects and non-JSON bodies.

MIT licensed.
