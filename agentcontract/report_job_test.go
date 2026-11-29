package agentcontract

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestReportJobIsPartOfSignedAssignment(t *testing.T) {
	key := strings.Repeat("s", 32)
	reader := Principal{Namespace: "telegram", ID: "author", PrincipalID: "42"}
	a := Assignment{Schema: Version, InvocationID: uuid.New(), Agent: "mark", Author: reader, Readers: []Principal{reader},
		Text: "resume original task", Delivery: Route{Connector: "telegram", Source: "bot", Chat: "private", Message: "original"},
		Audience: Audience{Kind: "exact", Instance: "test", ChannelID: "private", ChannelType: "telegram-private", Complete: true}, Confirmation: Confirmation{ObservedAt: time.Now().UTC()}}
	plain, _ := json.Marshal(a)
	if strings.Contains(string(plain), "report_job") {
		t.Fatal("ordinary assignments changed shape")
	}
	job := ReportJob{JobID: uuid.New(), BindingSHA256: strings.Repeat("1", 64), InputSHA256: ReportInputSHA256("original worker message")}
	a.ReportJob = &job
	if err := a.Seal(key); err != nil {
		t.Fatal(err)
	}
	for _, modify := range []func(*ReportJob){
		func(j *ReportJob) { j.JobID = uuid.New() }, func(j *ReportJob) { j.BindingSHA256 = strings.Repeat("2", 64) },
		func(j *ReportJob) { j.PreviousInvocationID = new(uuid.New()) },
		func(j *ReportJob) { j.InputSHA256 = ReportInputSHA256("different worker message") },
	} {
		changed := job
		modify(&changed)
		clone := a
		clone.ReportJob = &changed
		if clone.Verify(key, time.Now()) == nil {
			t.Fatal("changed stage accepted")
		}
	}
	for _, previous := range []uuid.UUID{uuid.Nil, a.InvocationID} {
		j := job
		j.PreviousInvocationID = &previous
		if j.valid(a.InvocationID) {
			t.Fatal("invalid predecessor accepted")
		}
	}
	job.PreviousInvocationID = new(uuid.New())
	if err := a.Seal(key); err != nil || a.Verify(key, time.Now()) != nil {
		t.Fatal("valid continuation rejected", err)
	}
}

func TestReportJobClosureBindsEveryField(t *testing.T) {
	key := strings.Repeat("r", 32)
	r := ReportJobClose{Connector: "telegram", Source: "source", RequestID: uuid.New(), InvocationID: uuid.New(), JobID: uuid.New(), BindingSHA256: strings.Repeat("b", 64), Outcome: "delivered"}
	if err := r.Seal(key); err != nil || !r.Verify(key) {
		t.Fatal("failed to seal valid receipt", err)
	}
	for _, edit := range []func(*ReportJobClose){
		func(x *ReportJobClose) { x.RequestID = uuid.New() }, func(x *ReportJobClose) { x.InvocationID = uuid.New() },
		func(x *ReportJobClose) { x.JobID = uuid.New() }, func(x *ReportJobClose) { x.BindingSHA256 = strings.Repeat("c", 64) },
		func(x *ReportJobClose) { x.Source = "other" }, func(x *ReportJobClose) { x.Connector = "mattermost" }, func(x *ReportJobClose) { x.PreviousInvocationID = new(uuid.New()) },
		func(x *ReportJobClose) { x.Outcome = "cancelled" }, func(x *ReportJobClose) { x.Signature = "corrupt" },
	} {
		x := r
		edit(&x)
		if x.Verify(key) {
			t.Fatal("unbound close receipt accepted")
		}
	}
	r.Outcome = "pending"
	if r.Seal(key) == nil || r.Verify(key) {
		t.Fatal("unconfirmed outcome accepted")
	}
}
