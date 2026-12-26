# licers for Go

License-key verification for **Go** apps, against [Licers](https://licers.com): CLIs, servers, desktop tools, agents.

Every answer from the license server is **Ed25519-signed** with your account key and checked here (`crypto/ed25519`), with a fresh random nonce per call, so a cracked "fake license server", an edited response or a replayed one is refused. Standard library only, no dependencies.

```sh
go get licers.com/go/licers/v2
```

Your public key and product id are on the dashboard’s [Integration](https://app.licers.com/developers/integration) page. The public key is safe to ship inside your app. The longer examples below are complete files; the short ones show only the calls to add.

## Check a key

Run this when your app starts. The first check binds the device to the key; past the key’s device limit a new device is refused.

In the dashboard: create a product, then a license key for it.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"licers.com/go/licers/v2"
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
	case licers.IsNetwork(err), errors.Is(err, licers.ErrProtocol):
		// Offline, the server is down, or a proxy or Wi-Fi login page answered instead.
		// That is not "unlicensed": try again, or allow a few days since the last good
		// check.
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

	"licers.com/go/licers/v2"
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

	"licers.com/go/licers/v2"
)

func main() {
	// 1. Show this to the customer. They send it to you, and you create the file
	//    for that device: License keys -> ... -> Offline license file.
	fmt.Println("Device id:", licers.HWID())

	// 2. The customer saves the file next to your app. No network is used here.
	lic, err := licers.VerifyOfflineLicense("YOUR_PUBLIC_KEY", "license.lic", &licers.OfflineOptions{
		ProductID: "YOUR_PRODUCT_ID", // required: files for your other products are refused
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
- A file for every computer must be chosen on purpose: tick Any device (the API: any_device: true). A blank device id is refused.
- Air-gapped machines can also use a request code instead of the device id: see Air-gapped activation in the docs.

## With a request code (no device id to type)

The offline app shows a request code. The customer opens
https://licers.com/activate on any phone or computer that is online, pastes the
code, and brings the signed file back. Turn on "Customers activate offline" for
the product on the Products page (or paste the code in the dashboard where the
device id goes). The answer must come from a request this computer made, within
7 days, and is taken once. The SDK also refuses a file when the computer's clock
was set back.

```go
req, err := c.OfflineRequest(key, nil)                 // show req.Code, or req.URL as a QR code
lic, err := c.ActivateOffline(answer, "license.lic", nil) // the .lic text or its path
lic, err = c.CheckOffline("license.lic", nil)            // every start, no network
ret, err := c.ReturnOffline("license.lic", "")           // moving computers: show ret.Code
```

A return code entered at /activate frees the device place (it counts against the
product's device removals per 30 days). Refusals are `ErrInvalidLicense`; `err.(*licers.Error).Code` says why: `not_requested`, `activation_window`,
`returned`, `clock_set_back`, `clock_behind`.

## Check-in (files that must be renewed)

With "Files must be renewed" on for the product, every offline file ends within
that many days. Before then the app makes a renewal code from its file (no key
needed); the customer enters it at /activate and brings the new file back. It
works only while the key is still good, so a revoked or ended key reaches the
computer in time. When a file ends and the key goes on, the check refuses it
with the code `renewal_due`.

```go
ren, err := c.OfflineRenewal("license.lic", nil)         // show ren.Code, or ren.URL as a QR code
lic, err := c.ActivateOffline(answer, "license.lic", nil) // saved over the old file; old copies work until they end
```

## Usage credits offline

With "Offline usage credits" on for the product, every offline file carries up to
that many of the key's usage credits (taken from its balance when the file is made
or renewed). The app spends them with no network, never past what the file
carries. Credits a file doesn't use stay spent; a renewed file carries a fresh
allowance. The count is kept on the computer: someone who deletes it can spend the
file's credits again until the file ends, so keep files short with "Files must be
renewed".

```go
cr, err := c.UseOfflineCredits("license.lic", 1, nil) // 0 only reads: cr.Used, cr.Remaining, cr.Credits
// ErrUsageExceeded when used up; err.(*licers.Error).Code == "no_offline_credits" without credits
```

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

## Deactivate this computer

Your app's "Deactivate" button: frees this computer's place on the key, so the
customer can use it on another computer without asking you. It counts against
the same 30-day allowance as removals in the customer portal (Portal settings).

```go
left, err := c.Deactivate(ctx, key) // refused: ErrInvalidLicense, err.(*licers.Error).Code says why
```

A refusal says why: not activated on this computer, or the seller's rules (turned
off, or the allowance used up; the message says whom to contact). A network
error means it may still be activated. Forget the key on this device after a
success.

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

	"licers.com/go/licers/v2"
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

	// Save this id with the job BEFORE spending. After a lost answer, call again with the same id and amount: within 7 days it is charged only once.
	opID := "export:job-1042"
	usage, err := client.RecordUsageOp(ctx, key, 1, opID) // spend 1 credit, all or nothing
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
- Give each spend an operation id (op_id) and save it with the job first. After a network error, send the same op_id and amount again: within 7 days it is charged only once. A balance can’t tell you whether this job was charged.

## Remote variables

Values you change in the dashboard without shipping an update: a link, a message, a switch.

In the dashboard: add them on the Remote Variables page.

```go
package main

import (
	"context"
	"fmt"
	"log"

	"licers.com/go/licers/v2"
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

	"licers.com/go/licers/v2"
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

In the dashboard: on the Releases page, add the version and upload its file, or give an https download link with the file’s SHA-256 (required for a link: the SDK checks the download against it).

```go
package main

import (
	"context"
	"fmt"
	"log"

	"licers.com/go/licers/v2"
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
		fmt.Println("No update available for this license and channel.")
		return
	}
	fmt.Println("New version:", update.Version)
	fmt.Println("What's new:", update.Notes)
	fmt.Println("Download:", update.DownloadURL)
	// The answer and the file's SHA-256 are signed; DownloadURL and Notes are not.
	// Save the download to a file, then check it before you run or install it:
	if err := licers.VerifyDownload(update, "downloaded-setup.exe"); err != nil {
		fmt.Println("Do not install it:", err)
		return
	}
	fmt.Println("The download is genuine: safe to install.")
}
```

- The answer is signed, including “no update”. The download link is not: check its host and the file’s hash.
- “No update” also means none this key may have: an empty channel, or a key whose updates ended (it keeps the versions released until then). For the second the answer carries updates_ended and updates_until (Node: updatesEnded, updatesUntil), not signed: offer a renewal.
- A refusal from the server says why in its code: revoked, expired, blocked, not_in_beta, os_locked, hwid_limit or not_activated.

## What's new in 2.1.1

- An empty 403, or a page from a proxy or firewall, no longer ends a floating seat: only Licers' own refusal does.
- **A plain `http://` address** in `APIURL` works as before and is warned about once: anyone on the network can read the
  license key. A later version will refuse it. `http://licers.com` becomes `https://` by itself, and a local license
  server on your own network stays fine.
- **Returning an offline license** counts the credits other copies of the app spend at that moment.
- **Taking an offline answer:** two copies of the app with the same answer can't both take it, a file that can't be saved
  keeps the request open, and on Windows the save waits while another copy reads the file.
- **The device id** stays one when several copies of the app start together for the first time.

## What's new in 2.1

- **Floating seats:** the time left is counted by the server's clock, so a wrong computer clock can't end a seat.
- **`Active()`** is right from the moment `StartSession` returns.
- **Offline credits:** copies of the app running together no longer lose each other's spends.
- **Refused update checks and calls** carry the server's reason in `Error.Code` (for example `not_in_beta`).
- **Update checks** send the operating system, so a key locked to one OS gets its updates after an offline activation too.
- **Returning an offline license** gives the code even when the file can't be deleted.

## Upgrading from 1.x

2.0.0 is the module `licers.com/go/licers/v2`: change the import (and run
`go get licers.com/go/licers/v2`). One behaviour changes: **offline checks need
your product id.** `VerifyOfflineLicense`, `ActivateOfflineLicense` and
`UseOfflineCredits` return `ErrConfig` when `OfflineOptions.ProductID` is empty
(or the options are nil), before the file is read. The `Client` methods fill it
from `Options.ProductID`. One keypair signs every product of your account, so
without it a file for a cheaper product would pass. Everything else works as in
1.4.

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
