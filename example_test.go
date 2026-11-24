package licers_test

import (
	"context"
	"errors"
	"fmt"
	"log"

	"licers.com/go/licers"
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
