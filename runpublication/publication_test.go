package runpublication

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestReleaseRequiresSourceAndExactSubject(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	const agent = "test_agent"
	if err = root.Mkdir(agent, 0700); err != nil {
		t.Fatal(err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	saveKey := func(pub ed25519.PublicKey) {
		t.Helper()
		if err := root.WriteFile(agent+"/issuer.pub", []byte(base64.StdEncoding.EncodeToString(pub)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	saveKey(pub)
	now := time.Now().UTC()
	p := Publication{Agent: agent, Job: uuid.New(), Session: uuid.New(), Run: uuid.New(), TargetScope: strings.Repeat("1", 64), Expires: now.Add(time.Hour), Messages: []Message{{ID: uuid.New(), Role: "assistant", Kind: "progress", Text: "synthetic", CreatedAt: now}}}
	sign := func(p Publication, key ed25519.PrivateKey) []byte {
		t.Helper()
		body, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(map[string][]byte{"payload": body, "signature": ed25519.Sign(key, append([]byte(domain), body...))})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	ambiguous := bytes.Replace(body, []byte(`"agent":`), []byte(`"AGENT":"other","agent":`), 1)
	wrapped, err := json.Marshal(map[string][]byte{"payload": ambiguous, "signature": ed25519.Sign(key, append([]byte(domain), ambiguous...))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = Accept(root, agent, bytes.NewReader(wrapped), now); err == nil {
		t.Fatal("ambiguous signed fields")
	}
	raw := sign(p, key)
	otherPub, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Accept(root, agent, bytes.NewReader(sign(p, otherKey)), now); err == nil {
		t.Fatal("untrusted issuer")
	}
	id, err := Accept(root, agent, bytes.NewReader(raw), now)
	if err != nil {
		t.Fatal(err)
	}
	signWith := func(private ed25519.PrivateKey) func(ed25519.PublicKey, []byte) ([]byte, error) {
		return func(expected ed25519.PublicKey, payload []byte) ([]byte, error) {
			if !bytes.Equal(expected, pub) {
				t.Fatal("unexpected key requested")
			}
			return ed25519.Sign(private, payload), nil
		}
	}
	if _, err := Release(root, agent, bytes.NewReader(body), signWith(otherKey), now); err == nil {
		t.Fatal("unregistered source signer")
	}
	if again, err := Release(root, agent, bytes.NewReader(body), signWith(key), now); err != nil || again != id {
		t.Fatal("source release", err)
	}
	if again, err := Accept(root, agent, bytes.NewReader(raw), now); err != nil || id != again {
		t.Fatal("retry")
	}
	r, err := Read(root, agent, p.Job, p.TargetScope, now)
	if err != nil || r.Digest != id || len(r.Messages) != 1 {
		t.Fatal("read", err)
	}
	if _, err = Read(root, agent, p.Job, strings.Repeat("a", 64), now); err == nil {
		t.Fatal("wrong audience")
	}
	if _, err = Read(root, agent, uuid.New(), p.TargetScope, now); err == nil {
		t.Fatal("wrong job")
	}
	if _, err = Read(root, agent, p.Job, p.TargetScope, p.Expires); err == nil {
		t.Fatal("expired")
	}
	p.Messages[0].Text = "changed"
	if _, err = Accept(root, agent, bytes.NewReader(sign(p, key)), now); err == nil {
		t.Fatal("conflicting release accepted")
	}
	p.Job = uuid.New()
	p.Messages[0].Kind = "tool"
	if _, err = Accept(root, agent, bytes.NewReader(sign(p, key)), now); err == nil {
		t.Fatal("internal record accepted")
	}
	saveKey(otherPub)
	if _, err = Read(root, agent, r.Job, r.TargetScope, now); err == nil {
		t.Fatal("withdrawn source key")
	}
}
