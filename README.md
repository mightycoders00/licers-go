# licers for Go

License-key verification for **Go** apps, against [Licers](https://licers.com): CLIs, servers, desktop tools, agents.

Every answer from the license server is **Ed25519-signed** with your account key and checked here (`crypto/ed25519`), with a fresh random nonce per call, so a cracked "fake license server", an edited response or a replayed one is refused. Standard library only, no dependencies.

```sh
go get licers.com/go/licers
```

Your public key and product id are on the dashboard’s [Integration](https://app.licers.com/developers/integration) page. The public key is safe to ship inside your app. Each example below is a complete file.

## Check a key

Run this when your app starts. The first check binds the device to the key; past the key’s device limit a new device is refused.

In the dashboard: create a product, then a license key for it.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"licers.com/go/licers"
)

func main() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ // safe to ship inside your app
		ProductID:  "YOUR_PRODUCT_ID", // your product: refuses keys for your other products
		AppVersion: "2.4.1",           // shows in Analytics -> App versions
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	key := "XXXX-XXXX-XXXX-XXXX" // the customer's license key

	result, err := client.Validate(ctx, key)
	switch {
	case licers.IsNetwork(err):
		// Offline, or the server is down. That is not "unlicensed": try again, or
		// allow a few days since the last good check.
		log.Fatal("Could not reach the license server. Please try again.")
	case err != nil:
		// A forged or replayed answer, or a key for another of your products.
		log.Fatal("License check failed: ", err)
	case !result.Valid:
		// Expired, revoked, device limit reached... the server says which.
		log.Fatal("Not licensed: ", result.Error)
	}

	expires := result.ExpiresAt
	if expires == "" {
		expires = "never"
	}
	fmt.Println("Licensed. Expires:", expires)
}
```

- A refused key is a normal answer with a message. An unreachable server is an error: never treat it as “unlicensed”.

`Validate` returns a result with `Valid == false` (and a nil error) when the server refuses the key. Every error is a `*licers.Error`. A `Client` is safe for concurrent use.

## Entitlements

Switch features on per key: true/false, numbers or text. They come from the signed answer.

In the dashboard: set Entitlements (JSON) on the key or on its plan, for example {"pro": true, "seats": 5}.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"licers.com/go/licers"
)

func main() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ // safe to ship inside your app
		ProductID:  "YOUR_PRODUCT_ID", // your product: refuses keys for your other products
		AppVersion: "2.4.1",           // shows in Analytics -> App versions
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	key := "XXXX-XXXX-XXXX-XXXX" // the customer's license key

	result, err := client.Validate(ctx, key)
	if err != nil {
		log.Fatal(err)
	}
	if !result.Valid {
		log.Fatal("Not licensed: ", result.Error)
	}

	// Entitlements of this key, for example {"pro": true, "seats": 5, "tier": "gold"}.
	// They are read from the signed copy, so nobody can edit them on the way.
	if result.FeatureBool("pro") {
		fmt.Println("Pro features unlocked")
	}
	seats, ok := result.FeatureInt("seats")
	if !ok {
		seats = 1 // the key has no "seats"
	}
	tier, ok := result.FeatureString("tier")
	if !ok {
		tier = "basic"
	}
	fmt.Println("Seats:", seats, "Tier:", tier, "All:", result.Features)
}
```

- Compare with true exactly. The text "false" is not the same as false.

## Offline file

Check a signed .lic file with no internet at all, for air-gapped machines. Signature, product, expiry, device and operating system are all checked on the computer.

1. Your app shows its device id, and the customer sends it to you.
2. License keys → ⋯ → Offline license file: paste the device id, set how many days it lasts, download the .lic file.
3. Send it to the customer. Your app reads it from disk.

```go
package main

import (
	"errors"
	"fmt"
	"log"

	"licers.com/go/licers"
)

func main() {
	// 1. Show this to the customer. They send it to you, and you create the file
	//    for that device: License keys -> ... -> Offline license file.
	fmt.Println("Device id:", licers.HWID())

	// 2. The customer saves the file next to your app. No network is used here.
	lic, err := licers.VerifyOfflineLicense("YOUR_PUBLIC_KEY", "license.lic", &licers.OfflineOptions{
		ProductID: "YOUR_PRODUCT_ID", // your product
	})
	switch {
	case errors.Is(err, licers.ErrSignature):
		log.Fatal("The license file is missing, damaged or was edited.")
	case err != nil:
		log.Fatal("License file refused: ", err) // expired, other device, OS or product
	}

	// 3. Use it. An invalid license is always an error.
	fmt.Println("Licensed to:", lic.Customer, "Expires (unix time, 0 = never):", lic.ExpiresAt)
	if lic.FeatureBool("pro") {
		fmt.Println("Pro features unlocked")
	}
}
```

- Revoking a key can’t reach a file you already sent, so give files a short life.
- The expiry uses the computer’s own clock.
- A blank device id makes a file that works on any computer.

## Sign in with email

Instead of a key: `SignIn` shows a code and waits while the customer signs in to
the customer portal with the email on their license and approves this computer.
The token works wherever a key does, only on this device. Turn on "Sign in with
email" for the product on the Products page first; set `Options.ProductID`.

```go
token, err := client.SignIn(ctx, func(s *licers.SignIn) { fmt.Println("Open", s.URL, "and enter", s.Code) })
// keep the token, then use it instead of the key:
r, err := client.Validate(ctx, token)
if err == nil && r.SignedOut { /* signed out in the portal or dashboard: forget it, sign in again */ }
_ = client.SignOut(ctx, token) // your app's "Sign out"
```

Calls return `ErrSignedOut` when the sign-in has ended. Waiting can end with
`ErrSignInDenied` or `ErrSignInExpired`. `StartSignIn` gives you the code and URL
for your own window; `s.Wait(ctx)` collects the token.

## License server (no internet)

For networks without internet, the customer runs the free Licers License Server
(https://licers.com/docs#license-server). Point the client at it with
`&licers.Options{APIURL: "http://licensing-pc:8090", ProductID: "...", LocalServer: true}`, then
`Validate(ctx, "")` or `StartSession(ctx, "", nil)` (the key can be empty). The
SDK checks the server's file with your public key; entitlements, end date and
seat limit come from that file, and no seat lasts beyond the file. License-server
mode must be on: only then are the server's answers trusted, and only for
validating and seats. Usage credits, remote variables and update checks always
come from Licers itself.

## Usage credits

Meter what the customer does: “100 exports”, “5,000 AI calls a month”. Spending is all or nothing.

In the dashboard: give the key a credit limit, and a daily or monthly refill if you want one.

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"

	"licers.com/go/licers"
)

func main() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ // safe to ship inside your app
		ProductID:  "YOUR_PRODUCT_ID", // your product: refuses keys for your other products
		AppVersion: "2.4.1",           // shows in Analytics -> App versions
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	key := "XXXX-XXXX-XXXX-XXXX" // the customer's license key

	result, err := client.Validate(ctx, key) // first: this activates the device on the key
	if err != nil {
		log.Fatal(err)
	}
	if !result.Valid {
		log.Fatal("Not licensed: ", result.Error)
	}

	balance, err := client.GetUsage(ctx, key) // reads only
	if err != nil {
		log.Fatal(err)
	}
	if left := balance.Remaining(); left != nil { // nil = no limit
		fmt.Println("Left:", *left)
	}

	usage, err := client.RecordUsage(ctx, key, 1) // spend 1 credit, all or nothing
	if errors.Is(err, licers.ErrUsageExceeded) {
		fmt.Println("Out of credits.")
		return
	}
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Done. Used so far:", usage.Used)
}
```

- Check the key on this device first.
- After a network error the credits may already be spent: read the balance before trying again.

## Remote variables

Values you change in the dashboard without shipping an update: a link, a message, a switch.

In the dashboard: add them on the Remote Variables page.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"licers.com/go/licers"
)

func main() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ // safe to ship inside your app
		ProductID:  "YOUR_PRODUCT_ID", // your product: refuses keys for your other products
		AppVersion: "2.4.1",           // shows in Analytics -> App versions
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	key := "XXXX-XXXX-XXXX-XXXX" // the customer's license key

	result, err := client.Validate(ctx, key) // first: this activates the device on the key
	if err != nil {
		log.Fatal(err)
	}
	if !result.Valid {
		log.Fatal("Not licensed: ", result.Error)
	}

	// Values you set on the Remote Variables page. Signed, and only for valid keys.
	url, ok, err := client.GetVariable(ctx, key, "download_url") // ok is false when it isn't set
	if err != nil {
		log.Fatal(err)
	}
	everything, err := client.GetVariables(ctx, key) // all this key may see
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(url, ok, everything)
}
```

- Check the key on this device first.
- Values are text. A product’s value wins over one for all products.

## Floating seats

Let only N people run the app at the same time, on any computers.

In the dashboard: set Max concurrent sessions on the key.

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"

	"licers.com/go/licers"
)

func main() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ // safe to ship inside your app
		ProductID:  "YOUR_PRODUCT_ID", // your product: refuses keys for your other products
		AppVersion: "2.4.1",           // shows in Analytics -> App versions
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	key := "XXXX-XXXX-XXXX-XXXX" // the customer's license key

	// Takes a seat and keeps it with heartbeats in the background until Stop.
	seat, err := client.StartSession(ctx, key, func(reason string) {
		log.Print("Seat lost: ", reason) // save the user's work
	})
	if errors.Is(err, licers.ErrSeatUnavailable) {
		log.Fatal("No seat: ", err)
	}
	if err != nil {
		log.Fatal(err)
	}
	defer seat.Stop() // frees the seat for someone else
	fmt.Println("Seat taken:", seat.SeatsUsed, "of", seat.SeatsMax)

	// ... your app runs here. Call this at safe points (before a save, between
	// jobs). It returns an error once the seat is gone.
	if err := seat.EnsureActive(); err != nil {
		log.Print("Seat lost: ", err)
	}
}
```

- If the server can’t be reached, the seat is kept until its last signed expiry and then given up.
- A crashed app frees its seat by itself after the session timeout.

## Updates

Tell the customer about a new version. Only a valid, active key is given the download link.

In the dashboard: add the version and its download link on the Releases page.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"licers.com/go/licers"
)

func main() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ // safe to ship inside your app
		ProductID:  "YOUR_PRODUCT_ID", // your product: refuses keys for your other products
		AppVersion: "2.4.1",           // shows in Analytics -> App versions
	})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	key := "XXXX-XXXX-XXXX-XXXX" // the customer's license key

	update, err := client.CheckUpdate(ctx, key, "2.4.1", "stable") // or "beta"
	if err != nil {
		log.Fatal(err)
	}
	if !update.UpdateAvailable {
		fmt.Println("You have the latest version.")
		return
	}
	fmt.Println("New version:", update.Version)
	fmt.Println("What's new:", update.Notes)
	// The answer is signed, but DownloadURL and Notes are not: check the URL is on
	// your own host, and verify the file against a hash you publish.
	fmt.Println("Download:", update.DownloadURL)
}
```

- The answer is signed, including “no update”. The download link is not: check its host and the file’s hash.

## Errors

| Error | Meaning |
|---|---|
| `ErrNetwork` | Server unreachable: retry, or apply a grace period |
| `ErrServer` | The server answered 5xx: an outage, not a verdict on the key |
| `ErrSignature` | Signature or nonce check failed: forged, edited or replayed (or a damaged license file) |
| `ErrProductMismatch` | Correctly signed, but for another of your products |
| `ErrInvalidLicense` | The server (or an offline file) refused the key |
| `ErrUsageExceeded` | Not enough credits; nothing was spent |
| `ErrSeatUnavailable` | No free floating seat, or a held seat was lost |
| `ErrProtocol` | Not a usable reply (a proxy or captive portal; redirects are never followed) |

Test with `errors.Is(err, licers.ErrSignature)` and the rest. `licers.IsNetwork(err)` covers the first two, `licers.IsRefusal(err)` the refusals.

Entitlements and variables are read only from the signed copy, and redirects are never followed, also with your own `Options.HTTPClient`.

## Device id

`licers.HWID()` is SHA-256 of `"licers:"` + the OS machine id (Windows `MachineGuid`, Linux `/etc/machine-id`, macOS `IOPlatformUUID`). Every Licers SDK except Python computes the same value on the same machine. Where none can be read, a random id is stored once in the user's data folder. Set `Options.HWID` to use your own.

## Tests

```sh
go test ./...
```

The tests start `../testkit/fake-server.mjs` (needs Node). It signs with a real Ed25519 key and misbehaves on purpose: forged, unsigned and replayed answers, the wrong product, 5xx, redirects and non-JSON bodies.

MIT licensed.
