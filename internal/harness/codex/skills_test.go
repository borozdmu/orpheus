package codex

import (
	"encoding/json"
	"slices"
	"testing"
)

func TestSkillReload(t *testing.T) {
	const cwd = "/home/user/workspace"
	const root = "/home/user/.agents/skills/"
	const report = "report/SKILL.md"
	const audit = "team/audit/SKILL.md"
	const helper = "report/scripts/prepare.py"
	type skill struct {
		Path    string `json:"path"`
		Enabled *bool  `json:"enabled,omitempty"`
	}
	enabled := skill{root + report, new(true)}
	for _, tc := range []struct {
		name     string
		files    []string
		skills   []skill
		otherCwd bool
		problem  *string
		rpcError bool
		accept   bool
	}{
		{name: "new version", skills: []skill{enabled}, accept: true},
		{name: "empty catalog", skills: []skill{}},
		{name: "missing catalog"},
		{name: "different workspace", skills: []skill{enabled}, otherCwd: true},
		{name: "same file in another home", skills: []skill{{"/home/other/.agents/skills/" + report, new(true)}}},
		{name: "different skill", skills: []skill{{root + audit, new(true)}}},
		{name: "disabled", skills: []skill{{root + report, new(false)}}},
		{name: "missing enabled", skills: []skill{{Path: root + report}}},
		{name: "skill rejected", skills: []skill{enabled}, problem: new(root + report)},
		{name: "unknown error path", skills: []skill{enabled}, problem: new("")},
		{name: "unrelated skill", skills: []skill{enabled}, problem: new(root + audit), accept: true},
		{name: "second skill missing", files: []string{report, audit}, skills: []skill{enabled}},
		{name: "both skills and helper", files: []string{report, helper, audit}, skills: []skill{{root + audit, new(true)}, enabled}, accept: true},
		{name: "helper only", files: []string{helper}, skills: []skill{}, accept: true},
		{name: "request rejected", rpcError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls int
			rpc, _ := newRPC(t, func(req map[string]json.RawMessage) any {
				calls++
				var params struct {
					Cwds        []string
					ForceReload bool
				}
				if string(req["method"]) != "\"skills/list\"" || json.Unmarshal(req["params"], &params) != nil || !params.ForceReload || !slices.Equal(params.Cwds, []string{cwd}) {
					t.Error("wrong refresh request")
				}
				if tc.rpcError {
					return map[string]any{"id": req["id"], "error": map[string]any{"code": -32603, "message": "catalog unavailable"}}
				}
				row := map[string]any{"cwd": cwd}
				if tc.otherCwd {
					row["cwd"] = "/home/other/workspace"
				}
				if tc.skills != nil {
					row["skills"] = tc.skills
				}
				if tc.problem != nil {
					row["errors"] = []map[string]string{{"path": *tc.problem}}
				}
				return map[string]any{"id": req["id"], "result": map[string]any{"data": []any{row}}}
			})
			d := Driver{rpc: rpc}
			files := tc.files
			if files == nil {
				files = []string{report}
			}
			if err := d.ReloadSkills(t.Context(), cwd, files); (err == nil) != tc.accept || calls != 1 {
				t.Fatalf("ReloadSkills returned %v, want success=%t, calls=%d", err, tc.accept, calls)
			}
		})
	}
}
