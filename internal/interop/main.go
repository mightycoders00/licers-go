// One SDK's run of the interop flow against a real Licers server (env vars
// API, PUB, PRODUCT, KEY, FLOAT_KEY, OFFLINE, HWID). Prints JSON, in the same
// shape as ../../testkit/interop-node.mjs.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"

	"licers.com/go/licers/v2"
)

func env(k string) string {
	v := os.Getenv(k)
	if v == "" {
		log.Fatalf("missing env %s", k)
	}
	return v
}

func main() {
	ctx := context.Background()
	c, err := licers.New(env("PUB"), &licers.Options{APIURL: env("API"), ProductID: env("PRODUCT"), AppVersion: "9.9.go", HWID: env("HWID")})
	must(err)
	out := map[string]any{}
	v, err := c.Validate(ctx, env("KEY"))
	must(err)
	out["valid"], out["features"] = v.Valid, v.Features
	if v.Error != "" {
		out["error"] = v.Error
	} else {
		out["error"] = nil
	}
	if v.Usage != nil {
		out["usage_before"] = map[string]any{"used": v.Usage.Used, "limit": v.Usage.Limit}
	}
	u, err := c.RecordUsage(ctx, env("KEY"), 2)
	must(err)
	out["usage_after"] = map[string]any{"used": u.Used, "limit": u.Limit, "spent": u.Spent}
	out["vars"], err = c.GetVariables(ctx, env("KEY"))
	must(err)
	s, err := c.StartSession(ctx, env("FLOAT_KEY"), nil)
	must(err)
	out["seat"] = map[string]any{"active": s.Active(), "max": s.SeatsMax}
	hb, _ := c.Heartbeat(ctx, s.LeaseID())
	out["heartbeat"] = hb.String()
	s.Stop()
	out["released"] = !s.Active()
	up, err := c.CheckUpdate(ctx, env("KEY"), "1.0.0", "stable")
	must(err)
	out["update"] = map[string]any{"available": up.UpdateAvailable, "version": up.Version}
	off, err := licers.VerifyOfflineLicense(env("PUB"), env("OFFLINE"), &licers.OfflineOptions{HWID: env("HWID"), ProductID: env("PRODUCT")})
	must(err)
	out["offline_customer"] = off.Customer
	wrong, _ := licers.New(env("PUB"), &licers.Options{APIURL: env("API"), ProductID: "wrong-product", HWID: env("HWID")})
	_, err = wrong.Validate(ctx, env("KEY"))
	switch {
	case errors.Is(err, licers.ErrProductMismatch):
		out["pin"] = "refused"
	case err == nil:
		out["pin"] = "accepted"
	default:
		out["pin"] = "other"
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
}

func must(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
