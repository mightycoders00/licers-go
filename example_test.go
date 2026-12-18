package licers_test

import (
	"context"
	"errors"
	"fmt"
	"log"

	"licers.com/go/licers/v2"
)

func Example() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{
		ProductID:  "YOUR_PRODUCT_ID", // rejects keys for your other products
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
		log.Print("Could not reach the license server: ", err) // retry, or a grace period
		return
	case err != nil:
		log.Fatal("License check failed: ", err) // forged answer, wrong product...
	case !result.Valid:
		log.Fatal("Not licensed: ", result.Error)
	}
	if result.FeatureBool("pro") {
		fmt.Println("Pro features unlocked")
	}

	// Usage credits
	if _, err := client.RecordUsage(ctx, key, 1); errors.Is(err, licers.ErrUsageExceeded) {
		fmt.Println("Out of credits")
	}

	// Remote variables
	if url, ok, _ := client.GetVariable(ctx, key, "download_url"); ok {
		fmt.Println("Download:", url)
	}

	// A floating seat, heartbeated in the background until Stop
	session, err := client.StartSession(ctx, key, func(reason string) { log.Print("Seat lost: ", reason) })
	if errors.Is(err, licers.ErrSeatUnavailable) {
		log.Fatal("All seats are in use")
	}
	defer session.Stop()

	// Updates (DownloadURL is not signed: check the host, verify the file's hash)
	if u, err := client.CheckUpdate(ctx, key, "2.4.1", "stable"); err == nil && u.UpdateAvailable {
		fmt.Println("Version", u.Version, "is out")
	}
}

func ExampleVerifyOfflineLicense() {
	lic, err := licers.VerifyOfflineLicense("YOUR_PUBLIC_KEY", "license.lic", &licers.OfflineOptions{ProductID: "YOUR_PRODUCT_ID"})
	if err != nil {
		log.Fatal("Offline license refused: ", err)
	}
	fmt.Println("Licensed to", lic.Customer)
}

// A computer with no internet: show a request code, then take the license file
// the customer brings back from the activate page.
func ExampleClient_OfflineRequest() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ProductID: "YOUR_PRODUCT_ID"})
	if err != nil {
		log.Fatal(err)
	}
	req, err := client.OfflineRequest("XXXX-XXXX-XXXX-XXXX", nil)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Enter this code at", client.ActivateURL()+":", req.Code) // or show req.URL as a QR code

	// Later: the .lic file from the activate page (its path, or its text).
	lic, err := client.ActivateOffline("D:/from-activate-page.lic", "license.lic", nil)
	if err != nil {
		log.Fatal("License file refused: ", err)
	}
	fmt.Println("Licensed until", lic.ExpiresAt)
}

// Every start: check the saved file, and renew it when the seller asks for
// check-in.
func ExampleClient_CheckOffline() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ProductID: "YOUR_PRODUCT_ID"})
	if err != nil {
		log.Fatal(err)
	}
	lic, err := client.CheckOffline("license.lic", nil)
	var e *licers.Error
	switch {
	case errors.As(err, &e) && e.Code == "renewal_due":
		renewal, err := client.OfflineRenewal("license.lic", nil)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Println("Renew this license at", renewal.URL) // the answer goes to ActivateOffline
	case err != nil:
		log.Fatal("Not licensed: ", err)
	default:
		fmt.Println("Pro:", lic.FeatureBool("pro"))
	}
}

// Offline usage credits: spent with no network, never past what the file carries.
func ExampleClient_UseOfflineCredits() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ProductID: "YOUR_PRODUCT_ID"})
	if err != nil {
		log.Fatal(err)
	}
	c, err := client.UseOfflineCredits("license.lic", 1, nil) // 0 only reads
	if errors.Is(err, licers.ErrUsageExceeded) {
		log.Fatal("No credits left in this file: renew it for more")
	} else if err != nil {
		log.Fatal(err)
	}
	fmt.Println(c.Remaining, "of", c.Credits, "credits left")
}

// Moving to another computer: the file is deleted here, and the return code
// frees this computer's place on the key.
func ExampleClient_ReturnOffline() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ProductID: "YOUR_PRODUCT_ID"})
	if err != nil {
		log.Fatal(err)
	}
	ret, err := client.ReturnOffline("license.lic", "")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("Enter this return code at the activate page:", ret.Code)
}

// "Deactivate this computer", so the key can be used on another one.
func ExampleClient_Deactivate() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ProductID: "YOUR_PRODUCT_ID"})
	if err != nil {
		log.Fatal(err)
	}
	left, err := client.Deactivate(context.Background(), "XXXX-XXXX-XXXX-XXXX")
	if err != nil {
		log.Fatal(err) // e.Code "deactivation_limit" when the 30-day allowance is used
	}
	fmt.Println("This computer is free.", left, "more this month.")
}

// Sign in with the email on the license instead of typing a key.
func ExampleClient_SignIn() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ProductID: "YOUR_PRODUCT_ID"})
	if err != nil {
		log.Fatal(err)
	}
	ctx := context.Background()
	token, err := client.SignIn(ctx, func(s *licers.SignIn) { fmt.Println("Open", s.URL, "and enter", s.Code) })
	if err != nil {
		log.Fatal(err) // ErrSignInDenied, ErrSignInExpired...
	}
	// Keep the token like a key: it works wherever a key does, on this device only.
	result, err := client.Validate(ctx, token)
	if err == nil && result.Valid {
		fmt.Println("Signed in")
	}
}

// Updates: the file's SHA-256 is signed, so check the download before running it.
func ExampleClient_CheckUpdate() {
	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{ProductID: "YOUR_PRODUCT_ID"})
	if err != nil {
		log.Fatal(err)
	}
	u, err := client.CheckUpdate(context.Background(), "XXXX-XXXX-XXXX-XXXX", "2.4.1", "stable")
	if err != nil || !u.UpdateAvailable {
		return
	}
	// Download u.DownloadURL (not signed: check it is HTTPS on a host you expect), then:
	if err := licers.VerifyDownload(u, "setup.exe"); err != nil {
		log.Fatal("Do not run this file: ", err)
	}
}
