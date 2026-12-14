package licers

import (
	"crypto/ed25519"
	"encoding/base64"
	"strings"
	"time"
)

// A local license server (the Licers License Server, for networks without
// internet) answers the same calls as Licers, signed with its own key, and
// sends its server file: signed by YOUR account key, it names that server key
// and what the server may hand out. Entitlements, end date and seat count come
// from the file, never from the server's answer. Format: sdks/server/FORMAT.md.

type serverFile struct {
	productID string
	seats     int64
	expiresAt int64
	features  map[string]any
	key       ed25519.PublicKey
}

// serverFileOf checks a server file with the account key built into the app.
func (c *Client) serverFileOf(v any) (*serverFile, error) {
	text, _ := v.(string)
	c.filesMu.Lock()
	f := c.files[text]
	c.filesMu.Unlock()
	if f == nil {
		parts := strings.Split(text, ".")
		if len(parts) != 3 || parts[0] != "LSRV1" {
			return nil, newErr(KindSignature, "The license server sent an unreadable server file")
		}
		notOurs := newErr(KindSignature, "The license server's file is not signed by this app's seller")
		sig, err := base64.RawURLEncoding.DecodeString(parts[2])
		if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(c.key, []byte("licers.server.v1|"+parts[1]), sig) {
			return nil, notOurs
		}
		raw, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil, notOurs
		}
		var j map[string]any
		if decodeJSON(raw, &j) != nil {
			return nil, notOurs
		}
		d := reply(j)
		damaged := newErr(KindSignature, "The license server's file is damaged")
		v, ok := d.integer("v")
		seats, ok2 := d.integer("seats")
		exp, ok3 := d.integer("expires_at")
		// The same rules as the license server's own reader (sdks/server/format.go).
		if !ok || v != 1 || !ok2 || !ok3 || seats < 1 || exp <= 0 || part(d["product_id"]) == "" || d.str("server_pub") == "" {
			return nil, damaged
		}
		pub, err := base64.StdEncoding.DecodeString(d.str("server_pub"))
		if err != nil || len(pub) != ed25519.PublicKeySize {
			return nil, newErr(KindSignature, "The license server's file names an unusable key")
		}
		features := d.object("features")
		if features == nil {
			features = reply{}
		}
		f = &serverFile{productID: part(d["product_id"]), seats: seats, expiresAt: exp, features: map[string]any(features), key: ed25519.PublicKey(pub)}
		c.filesMu.Lock()
		if len(c.files) > 16 {
			c.files = map[string]*serverFile{}
		}
		c.files[text] = f
		c.filesMu.Unlock()
	}
	if f.expiresAt <= time.Now().Unix() {
		return nil, &Error{Kind: KindInvalidLicense, Status: 403, Message: "The license server's license ended on " + isoDate(f.expiresAt)[:10] + ". Its administrator needs a new server file."}
	}
	return f, nil
}

// answerKey is the key that must have signed this answer, and the server file
// if a local license server sent it. A license server's key counts only with
// Options.LocalServer, and only for what a license server does (fromServer).
func (c *Client) answerKey(d reply, fromServer bool) (ed25519.PublicKey, *serverFile, error) {
	v, present := d["server_file"]
	if !present || v == nil {
		return c.key, nil, nil
	}
	if !c.local {
		return nil, nil, newErr(KindSignature, "This answer came from a license server, but this client is not set up for one (Options.LocalServer)")
	}
	if !fromServer {
		return nil, nil, newErr(KindSignature, "A license server cannot answer this: usage credits, remote variables and updates come from Licers itself")
	}
	f, err := c.serverFileOf(v)
	if err != nil {
		return nil, nil, err
	}
	claimed := f.productID
	if p, ok := d["product_id"]; ok {
		claimed = part(p)
	}
	if claimed != f.productID {
		return nil, nil, newErr(KindSignature, "The license server answered for another product than its file")
	}
	return f.key, f, nil
}

// isoDate writes unix seconds the way the server writes dates.
func isoDate(sec int64) string { return time.Unix(sec, 0).UTC().Format("2006-01-02T15:04:05.000Z") }
