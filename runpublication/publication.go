// Package runpublication reads visible run excerpts released by the source custodian.
// The custodian provisions an Ed25519 public key per agent outside the agent sandbox.
package runpublication

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
)

const domain = "orpheus-visible-run-publication-v1\n"
const maxEnvelope = 8 << 20

var ErrUnavailable = errors.New("run publication unavailable")
var agentID = regexp.MustCompile("^[a-z][a-z0-9_-]{0,63}$")
var digest = regexp.MustCompile("^[a-f0-9]{64}$")

type Message struct {
	ID        uuid.UUID `json:"id"`
	Role      string    `json:"role"`
	Kind      string    `json:"kind"`
	Text      string    `json:"text"`
	CreatedAt time.Time `json:"created_at"`
}

// TargetScope binds the Telegram source, chat, topic, roster epoch and attested Kord audience.
type Publication struct {
	Agent       string    `json:"agent"`
	Job         uuid.UUID `json:"job_id"`
	Session     uuid.UUID `json:"session_id"`
	Run         uuid.UUID `json:"run_id"`
	TargetScope string    `json:"target_scope"`
	Expires     time.Time `json:"expires"`
	Messages    []Message `json:"messages"`
}

type Receipt struct {
	Publication
	Digest string
}

func strict(data []byte, value any) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	return d.Decode(value) == nil && d.Decode(new(any)) == io.EOF
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || int64(len(raw)) > limit {
		return nil, ErrUnavailable
	}
	return raw, nil
}

func readFile(root *os.Root, name string, limit int64) ([]byte, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > limit {
		return nil, ErrUnavailable
	}
	return readBounded(f, limit)
}

type envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

func issuer(root *os.Root, agent string) (ed25519.PublicKey, error) {
	if !agentID.MatchString(agent) {
		return nil, ErrUnavailable
	}
	text, err := readFile(root, agent+"/issuer.pub", 128)
	if err != nil {
		return nil, ErrUnavailable
	}
	key, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSuffix(string(text), "\n"))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, ErrUnavailable
	}
	return key, nil
}

func verify(root *os.Root, agent string, raw []byte, now time.Time) (Receipt, error) {
	var signed envelope
	key, err := issuer(root, agent)
	if err != nil || !strict(raw, &signed) ||
		!ed25519.Verify(key, append([]byte(domain), signed.Payload...), signed.Signature) {
		return Receipt{}, ErrUnavailable
	}
	return parsePayload(signed.Payload, agent, now)
}

func parsePayload(payload []byte, agent string, now time.Time) (Receipt, error) {
	var p Publication
	if !strict(payload, &p) || p.Agent != agent || p.Job == uuid.Nil || p.Session == uuid.Nil || p.Run == uuid.Nil ||
		!digest.MatchString(p.TargetScope) || !p.Expires.After(now) || len(p.Messages) == 0 {
		return Receipt{}, ErrUnavailable
	}
	// One wire representation prevents conflicting interpretations of duplicate
	// keys, case aliases, invalid Unicode and numeric or time representations.
	canonical, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canonical, payload) {
		return Receipt{}, ErrUnavailable
	}
	ids := make(map[uuid.UUID]bool, len(p.Messages))
	for _, m := range p.Messages {
		visible := m.Role == "user" && m.Kind == "" ||
			m.Role == "assistant" && slices.Contains([]string{"answer", "progress"}, m.Kind)
		if !visible || m.ID == uuid.Nil || ids[m.ID] || m.CreatedAt.IsZero() || len(m.Text) > 512<<10 {
			return Receipt{}, ErrUnavailable
		}
		ids[m.ID] = true
	}
	sum := sha256.Sum256(append([]byte(domain), payload...))
	return Receipt{Publication: p, Digest: hex.EncodeToString(sum[:])}, nil
}

func object(agent string, job uuid.UUID, scope string) string {
	return agent + "/runs/" + job.String() + "/" + scope + ".json"
}

// Read checks the current source key and expiry on each access.
func Read(root *os.Root, agent string, job uuid.UUID, scope string, now time.Time) (Receipt, error) {
	if !agentID.MatchString(agent) || job == uuid.Nil || !digest.MatchString(scope) {
		return Receipt{}, ErrUnavailable
	}
	raw, err := readFile(root, object(agent, job, scope), maxEnvelope)
	if err != nil {
		return Receipt{}, err
	}
	r, err := verify(root, agent, raw, now)
	if err != nil || r.Job != job || r.TargetScope != scope {
		return Receipt{}, ErrUnavailable
	}
	return r, nil
}

// Accept installs a verified immutable object. An identical retry succeeds.
// The directory is writable only by the custodian and read-only at the receiver.
func Accept(root *os.Root, agent string, in io.Reader, now time.Time) (string, error) {
	raw, err := readBounded(in, maxEnvelope)
	if err != nil {
		return "", err
	}
	r, err := verify(root, agent, raw, now)
	if err != nil {
		return "", err
	}
	dir := agent + "/runs/" + r.Job.String()
	if err = root.MkdirAll(dir, 0750); err != nil {
		return "", err
	}
	tmp := dir + "/." + uuid.NewString()
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0640)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Remove(tmp) }()
	_, err = f.Write(raw)
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err = errors.Join(err, closeErr); err != nil {
		return "", err
	}
	if err = root.Link(tmp, object(agent, r.Job, r.TargetScope)); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	stored, err := Read(root, agent, r.Job, r.TargetScope, now)
	if err != nil || stored.Digest != r.Digest {
		return "", ErrUnavailable
	}
	return r.Digest, nil
}

// Release signs a custodian-selected export for its exact recipient and installs it.
// The signer must control the independently enrolled source key. No database
// credentials, old invocation or native transcript API is used here.
func Release(root *os.Root, agent string, in io.Reader, sign func(ed25519.PublicKey, []byte) ([]byte, error), now time.Time) (string, error) {
	key, err := issuer(root, agent)
	if err != nil {
		return "", err
	}
	payload, err := readBounded(in, maxEnvelope*3/4-1024)
	if err != nil {
		return "", err
	}
	payload = bytes.TrimSpace(payload)
	if _, err = parsePayload(payload, agent, now); err != nil {
		return "", err
	}
	signature, err := sign(key, append([]byte(domain), payload...))
	if err != nil {
		return "", ErrUnavailable
	}
	raw, err := json.Marshal(envelope{Payload: payload, Signature: signature})
	if err != nil {
		return "", err
	}
	return Accept(root, agent, bytes.NewReader(raw), now)
}
