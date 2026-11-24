// Package licers verifies license keys against the Licers service
// (https://licers.com).
//
// Every answer from the license server is Ed25519-signed with your account
// key and checked here, with a fresh random nonce per call, so a cracked
// "fake license server", an edited response or a replayed one is refused.
// It has no dependencies outside the standard library.
//
//	client, err := licers.New("YOUR_PUBLIC_KEY", &licers.Options{
//		ProductID:  "YOUR_PRODUCT_ID", // rejects keys for your other products
//		AppVersion: "2.4.1",           // shows in Analytics -> App versions
//	})
//	if err != nil {
//		log.Fatal(err)
//	}
//	result, err := client.Validate(ctx, "XXXX-XXXX-XXXX-XXXX")
//	switch {
//	case licers.IsNetwork(err):
//		// offline or an outage: retry, or apply a grace period
//	case err != nil:
//		// forged/replayed answer, wrong product...: do not trust it
//	case !result.Valid:
//		fmt.Println("Not licensed:", result.Error)
//	case result.FeatureBool("pro"):
//		// unlock pro features
//	}
//
// A refused key is a result with Valid == false, not an error. Errors are
// *licers.Error values; test them with errors.Is(err, licers.ErrSignature)
// and friends, or with IsNetwork and IsRefusal.
package licers
